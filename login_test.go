package twofactor_test

import (
	"net/url"
	"testing"
	"time"

	"go.laravel.com/model"

	"github.com/laragopher/twofactor"
)

// credentials is the form of the login route.
func credentials(user *User, extra ...string) url.Values {
	form := url.Values{"email": {user.Email}, "password": {password}}
	for i := 0; i+1 < len(extra); i += 2 {
		form.Set(extra[i], extra[i+1])
	}

	return form
}

func TestAUserWithoutTwoFactorAuthenticationLogsInAtOnce(t *testing.T) {
	c := newApp(t)
	user := seedUser(t, c)

	c.Post("/login", credentials(user)).AssertRedirect("/").AssertAuthenticatedAs(user)
}

func TestAUserWithTwoFactorAuthenticationOffAfterCreateLogsInAtOnce(t *testing.T) {
	c := newApp(t)
	user := seedUser(t, c)
	if _, err := twofactor.Create(c.Context(), user); err != nil {
		t.Fatal(err)
	}

	c.Post("/login", credentials(user)).AssertRedirect("/").AssertAuthenticated()
}

func TestWrongCredentialsAreAnErrorOnTheEmailField(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	form := credentials(user)
	form.Set("password", "wrong")
	c.Post("/login", form).AssertInvalid("email").AssertGuest()
}

func TestTheFirstStepAsksForTheCodeAndKeepsNoPassword(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.Post("/login", credentials(user, "remember", "1")).AssertOK().AssertViewIs("twofactor::login").
		AssertSee("Confirm code").AssertDontSee("Remember this device").AssertGuest().
		AssertSessionWhere("_2fa_login", func(waiting map[string]any) bool {
			return len(waiting) == 3 && waiting["id"] == "1" && waiting["remember"] == true && waiting["expires_at"] != nil
		})
}

func TestTheSecondStepLogsTheUserIn(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.Post("/login", credentials(user)).AssertOK()

	c.Post("/login/code", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertRedirect("/").
		AssertAuthenticatedAs(user).AssertSessionMissing("_2fa_login")
}

func TestAWrongCodeKeepsTheLoginWaitingAndTheRightOneFinishesIt(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.Post("/login", credentials(user)).AssertOK()

	c.Post("/login/code", url.Values{"2fa_code": {"000000"}}).AssertUnprocessable().AssertViewIs("twofactor::login").
		AssertSee("The code is invalid or has expired.").AssertGuest().AssertSessionPresent("_2fa_login")
	c.Post("/login/code", url.Values{"2fa_code": {recoveryCodes(t, c, user)[0]}}).AssertRedirect("/").AssertAuthenticated()
}

func TestTheCodeMayComeWithTheCredentials(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.Post("/login", credentials(user, "2fa_code", codeNow(t, c, user, 0))).AssertRedirect("/").AssertAuthenticated().
		AssertSessionMissing("_2fa_login")
}

func TestAWrongCodeWithTheCredentialsAsksAgain(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.Post("/login", credentials(user, "2fa_code", "000000")).AssertUnprocessable().AssertSee("The code is invalid or has expired.").
		AssertGuest().AssertSessionPresent("_2fa_login")
}

func TestTheRememberFlagOfTheFirstStepIsKept(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.Post("/login", credentials(user, "remember", "1")).AssertOK()

	c.Post("/login/code", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertAuthenticated().AssertCookiePresent("remember_web")
}

func TestASafeDeviceLogsInWithoutTheCode(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.SafeDevices.Enabled = true })
	user := enroll(t, c)
	c.Post("/login", credentials(user)).AssertOK().AssertSee("Remember this device")

	asked := c.Post("/login/code", url.Values{"2fa_code": {codeNow(t, c, user, 0)}, "safe_device": {"on"}}).AssertRedirect("/")
	token := asked.Cookie("_2fa_remember").Value

	c.NewBrowser().WithCookie("_2fa_remember", token).Post("/login", credentials(user)).AssertRedirect("/").AssertAuthenticated()
	c.NewBrowser().Post("/login", credentials(user)).AssertOK().AssertGuest()
}

func TestTheSecondStepNeedsAFirstOne(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.Post("/login/code", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertError(twofactor.ErrLoginExpired)
}

func TestALoginExpiresAfterItsTimeToLive(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.Post("/login", credentials(user)).AssertOK()

	c.Travel(5*time.Minute + time.Second)
	c.Post("/login/code", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertError(twofactor.ErrLoginExpired).
		AssertSessionMissing("_2fa_login")
}

func TestALoginEndsWhenTheUserIsGone(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.Post("/login", credentials(user)).AssertOK()
	if err := model.Delete(c.Context(), user); err != nil {
		t.Fatal(err)
	}

	c.Post("/login/code", url.Values{"2fa_code": {"123456"}}).AssertError(twofactor.ErrLoginExpired).AssertSessionMissing("_2fa_login")
}

func TestTheApplicationsUserProviderCanEndALogin(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.Post("/login", credentials(user)).AssertOK()

	c.Post("/login/code/suspended", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertError(twofactor.ErrLoginExpired).
		AssertGuest()
}

func TestTooManyWrongCodesStopALogin(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.Post("/login", credentials(user)).AssertOK()
	for range 5 {
		c.Post("/login/code", url.Values{"2fa_code": {"000000"}}).AssertUnprocessable()
	}

	c.Post("/login/code", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertTooManyRequests().AssertGuest()
}
