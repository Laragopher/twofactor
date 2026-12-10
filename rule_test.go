package twofactor_test

import (
	"net/url"
	"testing"
	"time"

	"go.laravel.com/auth"

	"github.com/laragopher/metatesting"
	"github.com/laragopher/twofactor"
)

func TestTheRuleFailsAGuestAndAUserWithoutTwoFactorAuthentication(t *testing.T) {
	c := newApp(t)
	user := seedUser(t, c)
	rule := twofactor.Totp[User]()

	if got := metatesting.Check(t, c.Context(), rule, "123456"); len(got) != 1 {
		t.Fatalf("guest: messages = %v", got)
	}
	if got := metatesting.Check(t, auth.WithUser(c.Context(), user), rule, "123456"); len(got) != 1 {
		t.Fatalf("user without two-factor: messages = %v", got)
	}
}

func TestTheRuleAcceptsTotpAndRecoveryCodes(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	ctx := auth.WithUser(c.Context(), user)
	rule := twofactor.Totp[User]()

	if got := metatesting.Check(t, ctx, rule, codeNow(t, c, user, 0)); len(got) != 0 {
		t.Fatalf("code: messages = %v", got)
	}
	if got := metatesting.Check(t, ctx, rule, recoveryCodes(t, c, user)[0]); len(got) != 0 {
		t.Fatalf("recovery code: messages = %v", got)
	}
}

func TestTheRuleCanExcludeRecoveryCodes(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	ctx := auth.WithUser(c.Context(), user)
	code := recoveryCodes(t, c, user)[0]

	if got := metatesting.Check(t, ctx, twofactor.Totp[User]().ExcludeRecovery(), code); len(got) != 1 {
		t.Fatalf("messages = %v, want a failure", got)
	}
	if got := metatesting.Check(t, ctx, twofactor.Totp[User](), code); len(got) != 0 {
		t.Fatalf("the code was used by the excluded check: %v", got)
	}
}

func TestTheRuleFailsAWrongCodeOrOneOlderThanTheWindow(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	ctx := auth.WithUser(c.Context(), user)
	old := codeNow(t, c, user, -2)

	for _, value := range []any{"000000", old, true, 1.5} {
		if got := metatesting.Check(t, ctx, twofactor.Totp[User](), value); len(got) != 1 {
			t.Fatalf("%v: messages = %v", value, got)
		}
	}
}

func TestTheRuleMessageIsTheFrameworkWordingAndCanBeReplaced(t *testing.T) {
	c := newApp(t)
	ctx := auth.WithUser(c.Context(), enroll(t, c))

	if got := metatesting.Check(t, ctx, twofactor.Totp[User](), "000000"); len(got) != 1 || got[0] != "The value field is invalid or has expired." {
		t.Fatalf("messages = %v", got)
	}
	if got := metatesting.Check(t, ctx, twofactor.Totp[User]().Message("Nope."), "000000"); len(got) != 1 || got[0] != "Nope." {
		t.Fatalf("messages = %v", got)
	}
}

func TestTheRuleAcceptsANumberAndRestoresItsLeadingZeros(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	ctx := auth.WithUser(c.Context(), user)

	// Find an instant whose code starts with zero, which a number loses.
	row, _ := twofactor.Load(c.Context(), user)
	start := at(2020, 1, 1, 0, 0, 0)
	for step := range 2000 {
		moment := start.Add(time.Duration(step) * 30 * time.Second)
		code, _ := row.MakeCode(moment, 0)
		if code[0] != '0' {
			continue
		}
		c.TravelTo(moment)
		number := 0
		for _, digit := range code {
			number = number*10 + int(digit-'0')
		}
		if got := metatesting.Check(t, ctx, twofactor.Totp[User](), number); len(got) != 0 {
			t.Fatalf("code %s as the number %d: messages = %v", code, number, got)
		}

		return
	}
	t.Fatal("no code with a leading zero was found")
}

func TestTheRuleInARequest(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	acting := c.ActingAs(user)

	acting.PostJSON("/rule", map[string]any{"code": "000000"}).AssertUnprocessable().
		AssertInvalidMessage("code", "The code field is invalid or has expired.")
	acting.PostJSON("/rule", map[string]any{"code": codeNow(t, c, user, 0)}).AssertOK().AssertSee("valid")
}

func TestTheRuleSkipsABlankField(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	c.ActingAs(user).Post("/rule", url.Values{"code": {""}}).AssertOK()
}
