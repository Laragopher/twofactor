package twofactor

import (
	"net/http"
	"regexp"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/rate"
	"go.laravel.com/web"
)

// Outcome says how far a code check or a login went.
type Outcome int

const (
	// Passed means no code was needed or the code was right. After [Attempt] and [Complete] it also means
	// the user is logged in.
	Passed Outcome = iota
	// CodeRequired means the request has no code yet: show the form that asks for it.
	CodeRequired
	// CodeInvalid means the code was wrong or it was used before: show the form again, with an error.
	CodeInvalid
	// BadCredentials means [Attempt] found no user with that login and password.
	BadCredentials
)

// Result is what [Verify], [Attempt] and [Complete] return.
type Result struct {
	// Outcome says whether the check passed.
	Outcome Outcome
	// Bypassed is true when a safe device skipped the code.
	Bypassed bool
	// Cookie identifies the device that the user asked to remember, or is nil. [Respond] attaches it;
	// attach it yourself with [web.Response.WithCookie] when you build the response.
	Cookie *http.Cookie
}

// codeInput is what the package reads from the request: the code, and the box that asks to remember the device.
type codeInput struct {
	Code       string `json:"2fa_code"`
	SafeDevice bool   `json:"safe_device"`
}

// codeShape is what a code looks like, a TOTP code or a recovery code.
var codeShape = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// rateKey is the key of the rate limit of a user.
func rateKey(kind, id string) string { return "two-factor|" + kind + "|" + id }

// check validates code with the rate limit, dispatches [Failed] on a wrong code and clears the limit on a right one.
// It returns a [*rate.TooManyAttemptsError] when the user tried too many codes, even for a right one.
func check[U auth.Authenticatable](r *web.Request, user *U, row *Authentication, code string, cfg Config) (bool, error) {
	limited := cfg.RateLimit.MaxAttempts > 0
	key := rateKey(row.AuthenticatableType, row.AuthenticatableID)
	if limited {
		if _, err := rate.Attempt(r, key, rate.Per(cfg.RateLimit.MaxAttempts, cfg.RateLimit.Decay)); err != nil {
			return false, err
		}
	}

	valid, err := validate(r, user, row, code, true)
	switch {
	case err != nil:
		return false, err
	case !valid:
		return false, event.Dispatch(r, Failed[U]{User: user})
	case limited:
		return true, rate.Clear(r, key)
	}

	return true, nil
}

// Verify checks the request of an enabled user, for a login of your own: the safe device skips the code;
// otherwise the code is read from the "2fa_code" input, either a TOTP or a recovery code, under the rate
// limit, and the "safe_device" input adds the device. A user without two-factor authentication passes.
// A request without a code gets [CodeRequired], a wrong one [CodeInvalid]. It returns a
// [*rate.TooManyAttemptsError] when the user tried too many codes, which [web.Fail] turns into a 429.
func Verify[U auth.Authenticatable](r *web.Request, user *U) (Result, error) {
	row, err := rowOf(r, user)
	if err != nil {
		return Result{}, err
	}

	return verify(r, user, row)
}

// verify is [Verify] for a row that was already loaded.
func verify[U auth.Authenticatable](r *web.Request, user *U, row *Authentication) (Result, error) {
	cfg := From(r)
	switch {
	case !row.Enabled():
		return Result{}, nil
	case cfg.SafeDevices.Enabled && row.isSafeDevice(r, cfg):
		return Result{Bypassed: true}, nil
	}

	input, err := r.Bind[codeInput]()
	switch {
	case err != nil:
		return Result{}, err
	case input.Code == "":
		return Result{Outcome: CodeRequired}, nil
	case !codeShape.MatchString(input.Code):
		return Result{Outcome: CodeInvalid}, nil
	}

	valid, err := check(r, user, row, input.Code, cfg)
	if err != nil || !valid {
		return Result{Outcome: CodeInvalid}, err
	}

	result := Result{}
	if cfg.SafeDevices.Enabled && input.SafeDevice {
		result.Cookie, err = row.addSafeDevice(r, cfg)
	}

	return result, err
}

// pending is the login that waits for its code, kept in the session. It holds no password.
type pending struct {
	ID        string `json:"id"`
	Remember  bool   `json:"remember"`
	ExpiresAt int64  `json:"expires_at"`
}

// Attempt is the first step of a login with two-factor authentication. It checks the credentials like
// [auth.Attempt]. A user without two-factor authentication, or on a safe device, is logged in. For another
// user it keeps only the user ID, the remember flag and an expiry in the session, never the password,
// and answers [CodeRequired]; if the request already has the code, it checks it like [Complete].
// A wrong login answers [BadCredentials].
//
// Run it on a route with [auth.Session]. The user who finishes with [Complete] is found again by ID.
func Attempt[U auth.Authenticatable](r *web.Request, login, password string, remember bool) (Result, error) {
	user, err := auth.Validate[U](r, login, password)
	if err != nil || user == nil {
		return Result{Outcome: BadCredentials}, err
	}
	row, err := rowOf(r, user)
	if err != nil {
		return Result{}, err
	}

	cfg := From(r)
	if !row.Enabled() || cfg.SafeDevices.Enabled && row.isSafeDevice(r, cfg) {
		return Result{Bypassed: row.Enabled()}, auth.Login(r, user, remember)
	}

	r.Session().Put(cfg.Login.Key, pending{
		ID:        (*user).AuthIdentifier(),
		Remember:  remember,
		ExpiresAt: date.Now(r).Add(cfg.Login.TTL).Unix(),
	})

	return finish(r, user, row, remember, cfg)
}

// Complete is the second step of a login: it reads the user that [Attempt] kept in the session, checks
// the code like [Verify] and, when it is right, logs the user in with the remember flag of the first
// step. A wrong code keeps the login waiting until it expires, under the rate limit. It returns
// [ErrLoginExpired] when no login is waiting.
//
// The user is found again by ID with [auth.ModelUsers], which ignores a custom [auth.Users] of the
// application, like one that hides suspended users. Pass that provider as users to use it.
func Complete[U auth.Authenticatable](r *web.Request, users ...auth.Users[U]) (Result, error) {
	cfg := From(r)
	waiting, ok := r.Session().Value[pending](cfg.Login.Key)
	if !ok || waiting.ExpiresAt <= date.Now(r).Unix() {
		r.Session().Forget(cfg.Login.Key)

		return Result{}, ErrLoginExpired
	}

	var finder auth.Users[U] = auth.ModelUsers[U]{}
	if len(users) > 0 {
		finder = users[0]
	}
	user, err := finder.Find(r, waiting.ID)
	if err != nil {
		return Result{}, err
	}
	if user == nil {
		r.Session().Forget(cfg.Login.Key)

		return Result{}, ErrLoginExpired
	}
	row, err := rowOf(r, user)
	if err != nil {
		return Result{}, err
	}

	return finish(r, user, row, waiting.Remember, cfg)
}

// finish checks the code of the request and logs the user in when it passes.
func finish[U auth.Authenticatable](r *web.Request, user *U, row *Authentication, remember bool, cfg Config) (Result, error) {
	result, err := verify(r, user, row)
	if err != nil || result.Outcome != Passed {
		return result, err
	}

	r.Session().Forget(cfg.Login.Key)

	return result, auth.Login(r, user, remember)
}

// Respond turns the result of [Attempt] or [Complete] into a response: a redirect to the intended page or "/"
// when it passed, the "twofactor::login" view asking for the code (status 200), or with an error (status
// 422), or the failed-login error of [auth.Attempt] on the "email" field. It attaches the safe-device cookie.
func Respond(r *web.Request, result Result) *web.Response {
	var response *web.Response
	switch result.Outcome {
	case CodeRequired:
		response = web.View("twofactor::login", loginPage{SafeDevices: From(r).SafeDevices.Enabled})
	case CodeInvalid:
		response = web.View("twofactor::login", loginPage{SafeDevices: From(r).SafeDevices.Enabled}).
			WithError("2fa_code", invalidCode).WithStatus(http.StatusUnprocessableEntity)
	case BadCredentials:
		response = web.Invalid("email", "These credentials do not match our records.")
	default:
		response = auth.RedirectIntended("/")
	}
	if result.Cookie != nil {
		response.WithCookie(result.Cookie)
	}

	return response
}

// loginPage is the data of the "twofactor::login" view.
type loginPage struct{ SafeDevices bool }

// invalidCode is the error text of a wrong code.
const invalidCode = "The code is invalid or has expired."
