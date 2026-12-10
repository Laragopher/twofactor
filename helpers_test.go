package twofactor_test

import (
	"context"
	"encoding/base32"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/laragopher/twofactor"
)

// User is the account of the tests: it has an email, which is its two-factor identifier.
type User struct {
	ID            int64
	Email         string
	Password      string
	RememberToken *string
}

func (u User) AuthIdentifier() string      { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string        { return u.Password }
func (u User) TwoFactorIdentifier() string { return u.Email }
func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}

	return *u.RememberToken
}

// Silent is a user that has no two-factor identifier.
type Silent struct {
	ID       int64
	Password string
}

func (u Silent) AuthIdentifier() string    { return strconv.FormatInt(u.ID, 10) }
func (u Silent) AuthPassword() string      { return u.Password }
func (u Silent) AuthRememberToken() string { return "" }
func (Silent) TableName() string           { return "users" }

// Anonymous is a user with an identifier but an issuer that is empty.
type Anonymous struct{ User }

func (Anonymous) TwoFactorIssuer() string { return "" }
func (Anonymous) TableName() string       { return "users" }

var migrations = []db.Migration{{
	Name: "2026_01_01_000000_create_users_table",
	Run: func(ctx context.Context) error {
		return schema.Create(ctx, "users", func(t *schema.Blueprint) {
			t.ID()
			t.String("email")
			t.String("password")
			t.String("remember_token").Nullable()
		})
	},
}}

// loginForm is what the login route reads.
type loginForm struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Remember bool   `json:"remember"`
}

// codeForm is what the rule route reads.
type codeForm struct {
	Code any `json:"code"`
}

const password = "secret"

var sessions = auth.Session[User]{}

func newApp(t testing.TB, configure ...func(*twofactor.Config)) *laraveltest.Client {
	t.Helper()

	return newAppEnv(t, nil, configure...)
}

func newAppEnv(t testing.TB, env map[string]string, configure ...func(*twofactor.Config)) *laraveltest.Client {
	t.Helper()
	vars := map[string]string{"DATABASE_URL": "sqlite::memory:", "TWOFACTOR_ISSUER": "", "APP_NAME": "Acme"}
	for key, value := range env {
		vars[key] = value
	}

	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{twofactor.New(configure...)},
		Migrations: migrations,
		Routes:     laravel.Routes{Web: routes},
	}, laraveltest.Env(vars), laraveltest.RefreshDatabase).WithoutRedirects().Freeze()
}

func routes(route *routing.Router, _ *config.Config) {
	route.Post("/login", func(r *web.Request) *web.Response {
		form, err := r.Bind[loginForm]()
		if err != nil {
			return web.Fail(err)
		}
		result, err := twofactor.Attempt[User](r, form.Email, form.Password, form.Remember)
		if err != nil {
			return web.Fail(err)
		}

		return twofactor.Respond(r, result)
	}).Middleware(sessions)
	route.Post("/login/code", func(r *web.Request) *web.Response {
		result, err := twofactor.Complete[User](r)
		if err != nil {
			return web.Fail(err)
		}

		return twofactor.Respond(r, result)
	}).Middleware(sessions)
	route.Post("/login/code/suspended", func(r *web.Request) *web.Response {
		result, err := twofactor.Complete[User](r, suspended{})
		if err != nil {
			return web.Fail(err)
		}

		return twofactor.Respond(r, result)
	}).Middleware(sessions)
	route.Post("/verify", func(r *web.Request) *web.Response {
		result, err := twofactor.Verify(r, r.User[User]())
		if err != nil {
			return web.Fail(err)
		}
		response := web.JSON(map[string]any{"outcome": result.Outcome, "bypassed": result.Bypassed})
		if result.Cookie != nil {
			response.WithCookie(result.Cookie)
		}

		return response
	}).Middleware(sessions)
	route.Post("/safe/add", func(r *web.Request) *web.Response {
		cookie, err := twofactor.AddSafeDevice(r, r.User[User]())
		if err != nil {
			return web.Fail(err)
		}

		return web.Text("added").WithCookie(cookie)
	}).Middleware(sessions)
	route.Get("/safe/check", func(r *web.Request) *web.Response {
		safe, err := twofactor.IsSafeDevice(r, r.User[User]())
		if err != nil {
			return web.Fail(err)
		}

		return web.Text(strconv.FormatBool(safe))
	}).Middleware(sessions)
	route.Get("/confirm", twofactor.ConfirmForm).Name("2fa.confirm").Middleware(sessions)
	route.Post("/confirm", twofactor.ConfirmHandler[User]()).Middleware(sessions)
	route.Get("/notice", twofactor.Notice("/enable")).Name("2fa.notice")
	route.Get("/notice-bare", twofactor.Notice(""))
	route.Get("/secret", func(*web.Request) *web.Response { return web.Text("secret") }).
		Middleware(sessions, twofactor.ConfirmCode[User]{})
	route.Get("/forced", func(*web.Request) *web.Response { return web.Text("forced") }).
		Middleware(sessions, twofactor.ConfirmCode[User]{Force: true})
	route.Get("/enabled", func(*web.Request) *web.Response { return web.Text("enabled") }).
		Middleware(sessions, twofactor.RequireEnabled[User]{})
	route.Get("/custom", func(*web.Request) *web.Response { return web.Text("custom") }).
		Middleware(sessions, twofactor.RequireEnabled[User]{Route: "custom.notice"}, twofactor.ConfirmCode[User]{Route: "custom.confirm"})
	route.Get("/custom/notice", twofactor.Notice("")).Name("custom.notice")
	route.Get("/custom/confirm", twofactor.ConfirmForm).Name("custom.confirm").Middleware(sessions)
	route.Post("/rule", func(r *web.Request) *web.Response {
		var form codeForm
		if err := r.ValidateInto(&form, rule.Field(&form.Code, twofactor.Totp[User]())); err != nil {
			return web.Fail(err)
		}

		return web.Text("valid")
	}).Middleware(sessions)
}

// seedUser creates the user of the tests.
func seedUser(t testing.TB, c *laraveltest.Client) *User {
	t.Helper()
	hashed, err := hash.Make(c.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	user := User{Email: "john@example.com", Password: hashed}
	if err := model.Create(c.Context(), &user); err != nil {
		t.Fatal(err)
	}

	return &user
}

// enroll creates the user, gives it the known secret and enables two-factor authentication.
func enroll(t testing.TB, c *laraveltest.Client) *User {
	t.Helper()
	user := seedUser(t, c)
	if _, err := twofactor.Create(c.Context(), user); err != nil {
		t.Fatal(err)
	}
	setSecret(t, c, user, secret)
	if err := twofactor.Enable(c.Context(), user); err != nil {
		t.Fatal(err)
	}

	return user
}

// secret is the secret of the PHP tests.
const secret = "KS72XBTN5PEBGX2IWBMVW44LXHPAQ7L3"

// setSecret replaces the shared secret of the user.
func setSecret(t testing.TB, c *laraveltest.Client, user *User, value string) {
	t.Helper()
	row, err := twofactor.Load(c.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	row.SharedSecret = crypt.NewEncrypted(value)
	if err := model.Save(c.Context(), row); err != nil {
		t.Fatal(err)
	}
}

// codeNow returns the code of the user at the clock of the application, moved by offset periods.
func codeNow(t testing.TB, c *laraveltest.Client, user *User, offset int) string {
	t.Helper()
	row, err := twofactor.Load(c.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	code, err := row.MakeCode(c.Now(), offset)
	if err != nil {
		t.Fatal(err)
	}

	return code
}

// recoveryCodes returns the unused recovery codes of the user.
func recoveryCodes(t testing.TB, c *laraveltest.Client, user *User) []string {
	t.Helper()
	codes, err := twofactor.RecoveryCodes(c.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	var unused []string
	for _, code := range codes {
		if code.UsedAt == nil {
			unused = append(unused, code.Code)
		}
	}

	return unused
}

// encode returns the Base32 of an ASCII secret.
func encode(text string) string { return base32.StdEncoding.EncodeToString([]byte(text)) }

// at is a UTC instant of the PHP tests.
func at(year int, month time.Month, day, hour, minute, second int) time.Time {
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC)
}

// ourEvents records only the events of the package, not the model ones.
func ourEvents(c *laraveltest.Client) *eventtest.Fake {
	return eventtest.New(c, eventtest.Only(
		twofactor.Enabled[User]{}, twofactor.Disabled[User]{}, twofactor.RecoveryCodesGenerated[User]{},
		twofactor.RecoveryCodesDepleted[User]{}, twofactor.Failed[User]{},
	))
}

// suspended is an auth.Users provider that finds nobody, like one that hides suspended accounts.
type suspended struct{ auth.ModelUsers[User] }

func (suspended) Find(context.Context, string) (*User, error) { return nil, nil }
