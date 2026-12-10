package twofactor_test

import (
	"net/url"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	"github.com/laragopher/twofactor"
)

// outcome posts to the verify route as the user and returns the outcome in the JSON answer.
func outcome(t *testing.T, c *laraveltest.Client, user *User, code string) int {
	t.Helper()
	form := url.Values{}
	if code != "" {
		form.Set("2fa_code", code)
	}

	return int(c.ActingAs(user).Post("/verify", form).AssertOK().JSON[map[string]any]()["outcome"].(float64))
}

func TestAUserWithoutTwoFactorAuthenticationPassesWithoutACode(t *testing.T) {
	c := newApp(t)
	user := seedUser(t, c)

	if got := outcome(t, c, user, ""); got != int(twofactor.Passed) {
		t.Fatalf("outcome = %d", got)
	}
}

func TestVerifyAsksForACodeAndRefusesAWrongOne(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	events := ourEvents(c)

	if got := outcome(t, c, user, ""); got != int(twofactor.CodeRequired) {
		t.Fatalf("no code: outcome = %d", got)
	}
	events.AssertNotDispatched[twofactor.Failed[User]]()

	if got := outcome(t, c, user, "000000"); got != int(twofactor.CodeInvalid) {
		t.Fatalf("wrong code: outcome = %d", got)
	}
	events.AssertDispatchedTimes[twofactor.Failed[User]](1)

	if got := outcome(t, c, user, "12 34!"); got != int(twofactor.CodeInvalid) {
		t.Fatalf("malformed code: outcome = %d", got)
	}
}

func TestVerifyAcceptsTotpOnceAndRecoveryCodes(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	code := codeNow(t, c, user, 0)

	if got := outcome(t, c, user, code); got != int(twofactor.Passed) {
		t.Fatalf("code: outcome = %d", got)
	}
	if got := outcome(t, c, user, code); got != int(twofactor.CodeInvalid) {
		t.Fatalf("replayed code: outcome = %d", got)
	}
	if got := outcome(t, c, user, recoveryCodes(t, c, user)[0]); got != int(twofactor.Passed) {
		t.Fatalf("recovery code: outcome = %d", got)
	}
}

func TestACodeInAJSONNumberIsAnInputError(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.ActingAs(user).PostJSON("/verify", map[string]any{"2fa_code": 123456}).AssertUnprocessable()
}

func TestTooManyWrongCodesRefuseEvenTheRightOne(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	for range 5 {
		outcome(t, c, user, "000000")
	}

	c.ActingAs(user).Post("/verify", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertTooManyRequests()
}

func TestTheRateLimitGivesTheAttemptsBackWithTime(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	for range 5 {
		outcome(t, c, user, "000000")
	}
	c.Travel(61 * time.Second)

	if got := outcome(t, c, user, codeNow(t, c, user, 0)); got != int(twofactor.Passed) {
		t.Fatalf("outcome = %d", got)
	}
}

func TestARightCodeClearsTheAttempts(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	for range 4 {
		outcome(t, c, user, "000000")
	}
	if got := outcome(t, c, user, codeNow(t, c, user, 0)); got != int(twofactor.Passed) {
		t.Fatalf("outcome = %d", got)
	}

	for range 4 {
		outcome(t, c, user, "000000")
	}
	if got := outcome(t, c, user, recoveryCodes(t, c, user)[0]); got != int(twofactor.Passed) {
		t.Fatalf("outcome after the clear = %d", got)
	}
}

func TestWithoutALimitAnyNumberOfWrongCodesIsAllowed(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.RateLimit.MaxAttempts = 0 })
	user := enroll(t, c)
	for range 10 {
		outcome(t, c, user, "000000")
	}

	if got := outcome(t, c, user, codeNow(t, c, user, 0)); got != int(twofactor.Passed) {
		t.Fatalf("outcome = %d", got)
	}
}

func TestTheLimitOfOneUserDoesNotLockAnother(t *testing.T) {
	c := newApp(t)
	first := enroll(t, c)
	for range 5 {
		outcome(t, c, first, "000000")
	}

	second := seedUser(t, c)
	if got := outcome(t, c, second, ""); got != int(twofactor.Passed) {
		t.Fatalf("outcome = %d", got)
	}
}

func TestASafeDeviceSkipsTheCodeWhenTheFeatureIsOn(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.SafeDevices.Enabled = true })
	user := enroll(t, c)

	// The device is only remembered when the user asks for it.
	asked := c.ActingAs(user).Post("/verify", url.Values{"2fa_code": {codeNow(t, c, user, 0)}, "safe_device": {"on"}}).AssertOK().
		AssertCookiePresent("_2fa_remember")
	token := asked.Cookie("_2fa_remember").Value

	skipped := c.NewBrowser().ActingAs(user).WithCookie("_2fa_remember", token).Post("/verify", nil).AssertOK().
		JSON[map[string]any]()
	if skipped["outcome"] != float64(twofactor.Passed) || skipped["bypassed"] != true {
		t.Fatalf("answer = %v", skipped)
	}
}

func TestTheDeviceIsNotRememberedWithoutTheInputOrWithTheFeatureOff(t *testing.T) {
	on := newApp(t, func(cfg *twofactor.Config) { cfg.SafeDevices.Enabled = true })
	user := enroll(t, on)
	on.ActingAs(user).Post("/verify", url.Values{"2fa_code": {codeNow(t, on, user, 0)}}).AssertOK().AssertCookieMissing("_2fa_remember")

	off := newApp(t)
	user = enroll(t, off)
	off.ActingAs(user).Post("/verify", url.Values{"2fa_code": {codeNow(t, off, user, 0)}, "safe_device": {"on"}}).AssertOK().
		AssertCookieMissing("_2fa_remember")
	if devices, _ := twofactor.SafeDevices(off.Context(), user); len(devices) != 0 {
		t.Fatalf("devices = %v", devices)
	}
}
