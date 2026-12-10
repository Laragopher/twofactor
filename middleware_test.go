package twofactor_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/laragopher/twofactor"
)

func TestRequireEnabledLetsAGuestAndAnEnabledUserThrough(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.Get("/enabled").AssertSee("enabled")
	c.ActingAs(user).Get("/enabled").AssertSee("enabled")
}

func TestRequireEnabledSendsOtherUsersToTheNotice(t *testing.T) {
	c := newApp(t)
	user := seedUser(t, c)

	c.ActingAs(user).Get("/enabled").AssertRedirectToRoute("2fa.notice")
	c.ActingAs(user).GetJSON("/enabled").AssertForbidden().AssertSee("You need to enable Two-Factor Authentication.")
}

func TestTheNoticeLinksToTheSetupPage(t *testing.T) {
	c := newApp(t)

	c.Get("/notice").AssertOK().AssertSee("You need to enable Two-Factor Authentication.").
		AssertSee("Go to enable Two-Factor Authentication.").AssertSeeHTML(`href="/enable"`)
	c.Get("/notice-bare").AssertOK().AssertDontSee("Go to enable")
}

func TestConfirmCodeLetsGuestsAndUsersWithoutTwoFactorThrough(t *testing.T) {
	c := newApp(t)

	c.Get("/secret").AssertSee("secret")
	c.ActingAs(seedUser(t, c)).Get("/secret").AssertSee("secret")
}

func TestConfirmCodeAsksTheBrowserAndFailsJSON(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.ActingAs(user).Get("/secret").AssertRedirectToRoute("2fa.confirm")
	c.ActingAs(user).GetJSON("/secret").AssertForbidden().AssertSee("Two-Factor Authentication is required.")
}

func TestTheConfirmPageAsksForTheCode(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.ActingAs(user).Get("/confirm").AssertOK().AssertViewIs("twofactor::confirm").
		AssertSee("To continue, open up your Authenticator app and issue your 2FA code.").AssertSee("Confirm code").
		AssertSeeHTML(`name="2fa_code"`).AssertSee("Go back")
}

func TestAWrongCodeIsAValidationErrorOnTheForm(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.ActingAs(user).From("/confirm").Post("/confirm", url.Values{"2fa_code": {"000000"}}).AssertRedirectBackWithErrors("2fa_code")
	c.ActingAs(user).PostJSON("/confirm", map[string]string{"2fa_code": "000000"}).AssertUnprocessable().
		AssertInvalidMessage("2fa_code", "The code is invalid or has expired.")
}

func TestConfirmingACodeSendsTheBrowserBackToItsPage(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	acting := c.ActingAs(user)
	acting.Get("/secret").AssertRedirectToRoute("2fa.confirm")

	acting.Post("/confirm", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertRedirect("http://example.com/secret").
		AssertSessionPresent("_2fa.confirm.expires_at")
	acting.Get("/secret").AssertSee("secret")
}

func TestConfirmingWithoutAnInterceptedPageGoesHome(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.ActingAs(user).Post("/confirm", url.Values{"2fa_code": {recoveryCodes(t, c, user)[0]}}).AssertRedirect("/")
}

func TestConfirmingACodeAsJSONAnswersAMessage(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.ActingAs(user).PostJSON("/confirm", map[string]string{"2fa_code": codeNow(t, c, user, 0)}).AssertOK().
		AssertSee("The 2FA code has been validated successfully.")
}

func TestAGuestCannotConfirmACode(t *testing.T) {
	newApp(t).Post("/confirm", url.Values{"2fa_code": {"123456"}}).AssertUnauthorized()
}

// longSession keeps the session of the tests alive longer than any confirmation.
var longSession = map[string]string{"SESSION_LIFETIME": "100000000"}

func TestAConfirmationLastsForTheConfiguredTimeToTheSecond(t *testing.T) {
	c := newAppEnv(t, longSession)
	user := enroll(t, c)
	acting := c.ActingAs(user)
	acting.Post("/confirm", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertRedirect("/")

	c.Travel(3 * time.Hour)
	acting.Get("/secret").AssertSee("secret")
	c.Travel(time.Second)
	acting.Get("/secret").AssertRedirectToRoute("2fa.confirm")
}

func TestAConfirmationCanLastForever(t *testing.T) {
	c := newAppEnv(t, longSession, func(cfg *twofactor.Config) { cfg.Confirm.For = twofactor.Forever })
	user := enroll(t, c)
	acting := c.ActingAs(user)
	acting.Post("/confirm", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertRedirect("/")

	c.Travel(100000 * time.Hour)
	acting.Get("/secret").AssertSee("secret")
}

func TestAForcedConfirmationAsksEvenAfterAConfirmation(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	acting := c.ActingAs(user)
	acting.Post("/confirm", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertRedirect("/")

	acting.Get("/secret").AssertSee("secret")
	acting.Get("/forced").AssertRedirectToRoute("2fa.confirm")
}

func TestTooManyWrongCodesStopTheConfirmation(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	acting := c.ActingAs(user)
	for range 5 {
		acting.From("/confirm").Post("/confirm", url.Values{"2fa_code": {"000000"}}).AssertRedirectBackWithErrors("2fa_code")
	}

	acting.Post("/confirm", url.Values{"2fa_code": {codeNow(t, c, user, 0)}}).AssertTooManyRequests()
}

func TestTheRoutesToSendUsersToCanBeNamed(t *testing.T) {
	c := newApp(t)

	c.ActingAs(seedUser(t, c)).Get("/custom").AssertRedirectToRoute("custom.notice")
	c.ActingAs(enroll(t, c)).Get("/custom").AssertRedirectToRoute("custom.confirm")
}
