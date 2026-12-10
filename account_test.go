package twofactor_test

import (
	"strings"
	"sync"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/model"

	"github.com/laragopher/twofactor"
)

func TestAUserWithoutARowIsDisabled(t *testing.T) {
	c := newApp(t)
	user := seedUser(t, c)

	enabled, err := twofactor.IsEnabled(c.Context(), user)
	if err != nil || enabled {
		t.Fatalf("enabled = %v, err = %v", enabled, err)
	}
	row, err := twofactor.Load(c.Context(), user)
	if err != nil || row.ID != 0 || row.Enabled() || row.AuthenticatableType != "user" || row.AuthenticatableID != "1" {
		t.Fatalf("row = %+v, err = %v", row, err)
	}
	if row.Digits != 6 || row.Seconds != 30 || row.Window != 1 || row.Algorithm != "sha1" {
		t.Fatalf("the unsaved row does not carry the TOTP setup: %+v", row)
	}
	if valid, err := twofactor.Validate(c.Context(), user, "123456", true); valid || err != nil {
		t.Fatalf("valid = %v, err = %v", valid, err)
	}
	c.AssertDatabaseEmpty("two_factor_authentications")
}

func TestCreateSavesADisabledRowWithASecretAndALabel(t *testing.T) {
	c := newApp(t)
	events := ourEvents(c)
	user := seedUser(t, c)

	row, err := twofactor.Create(c.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	if row.ID == 0 || row.Enabled() || len(row.String()) != 32 || row.Label != "Acme:john@example.com" {
		t.Fatalf("row = %+v", row)
	}
	c.AssertDatabaseCount("two_factor_authentications", 1)
	c.AssertDatabaseHas("two_factor_authentications", db.Values{"authenticatable_type": "user", "authenticatable_id": "1", "label": "Acme:john@example.com"})
	events.AssertNothingDispatched()
}

func TestTheSecretIsStoredEncrypted(t *testing.T) {
	c := newApp(t)
	row, err := twofactor.Create(c.Context(), seedUser(t, c))
	if err != nil {
		t.Fatal(err)
	}

	c.AssertDatabaseMissing("two_factor_authentications", db.Values{"shared_secret": row.String()})
}

func TestCreateOnAnEnabledUserTurnsItOffWithANewSecret(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.SafeDevices.Enabled = true })
	user := enroll(t, c)
	c.ActingAs(user).Post("/safe/add", nil).AssertOK()
	before, _ := twofactor.Load(c.Context(), user)

	after, err := twofactor.Create(c.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != before.ID || after.String() == before.String() || after.Enabled() || after.RecoveryCodes != nil || after.SafeDevices != nil || after.RecoveryCodesGeneratedAt != nil {
		t.Fatalf("row after = %+v", after)
	}
	if after.Label != before.Label {
		t.Fatalf("label = %q, want %q", after.Label, before.Label)
	}
	if enabled, _ := twofactor.IsEnabled(c.Context(), user); enabled {
		t.Fatal("the user is still enabled")
	}
}

func TestEnableGeneratesRecoveryCodesAndDispatchesTheEventsInOrder(t *testing.T) {
	c := newApp(t)
	events := ourEvents(c)
	user := seedUser(t, c)
	if _, err := twofactor.Create(c.Context(), user); err != nil {
		t.Fatal(err)
	}

	if err := twofactor.Enable(c.Context(), user); err != nil {
		t.Fatal(err)
	}
	row, _ := twofactor.Load(c.Context(), user)
	if !row.Enabled() || row.RecoveryCodesGeneratedAt == nil || len(recoveryCodes(t, c, user)) != 10 {
		t.Fatalf("row = %+v", row)
	}
	events.AssertDispatchedTimes[twofactor.RecoveryCodesGenerated[User]](1)
	events.AssertDispatched(func(e twofactor.Enabled[User]) bool { return e.User.ID == user.ID })
	if got := events.Dispatched[twofactor.Enabled[User]](); len(got) != 1 {
		t.Fatalf("Enabled events = %d", len(got))
	}
}

func TestEnableWithoutRecoveryCodes(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.Recovery.Enabled = false })
	events := ourEvents(c)
	user := seedUser(t, c)
	_, _ = twofactor.Create(c.Context(), user)

	if err := twofactor.Enable(c.Context(), user); err != nil {
		t.Fatal(err)
	}
	if got, _ := twofactor.RecoveryCodes(c.Context(), user); len(got) != 0 {
		t.Fatalf("recovery codes = %v", got)
	}
	events.AssertNotDispatched[twofactor.RecoveryCodesGenerated[User]]()
	events.AssertDispatchedTimes[twofactor.Enabled[User]](1)
}

func TestDisableDeletesTheRowAndAlwaysDispatchesTheEvent(t *testing.T) {
	c := newApp(t)
	events := ourEvents(c)
	user := enroll(t, c)

	if err := twofactor.Disable(c.Context(), user); err != nil {
		t.Fatal(err)
	}
	c.AssertDatabaseEmpty("two_factor_authentications")
	if enabled, _ := twofactor.IsEnabled(c.Context(), user); enabled {
		t.Fatal("the user is still enabled")
	}

	if err := twofactor.Disable(c.Context(), user); err != nil {
		t.Fatal(err)
	}
	events.AssertDispatchedTimes[twofactor.Disabled[User]](2)
}

func TestConfirmEnablesWithTheRightCodeOnce(t *testing.T) {
	c := newApp(t)
	events := ourEvents(c)
	user := seedUser(t, c)
	_, _ = twofactor.Create(c.Context(), user)
	setSecret(t, c, user, secret)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))

	confirmed, err := twofactor.Confirm(c.Context(), user, "716347")
	if !confirmed || err != nil {
		t.Fatalf("confirmed = %v, err = %v", confirmed, err)
	}
	row, _ := twofactor.Load(c.Context(), user)
	if !row.Enabled() || !row.EnabledAt.Equal(c.Now()) {
		t.Fatalf("enabled_at = %v, want %v", row.EnabledAt, c.Now())
	}
	events.AssertDispatchedTimes[twofactor.Enabled[User]](1)
	events.AssertDispatchedTimes[twofactor.RecoveryCodesGenerated[User]](1)

	if again, _ := twofactor.Confirm(c.Context(), user, "716347"); again {
		t.Fatal("the same code confirmed twice")
	}
}

func TestConfirmChecksTheCodeEvenWhenAlreadyEnabled(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	events := ourEvents(c)
	before, _ := twofactor.Load(c.Context(), user)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))

	if wrong, err := twofactor.Confirm(c.Context(), user, "000000"); wrong || err != nil {
		t.Fatalf("a wrong code confirmed = %v, err = %v", wrong, err)
	}
	if right, err := twofactor.Confirm(c.Context(), user, "716347"); !right || err != nil {
		t.Fatalf("the right code confirmed = %v, err = %v", right, err)
	}
	after, _ := twofactor.Load(c.Context(), user)
	if after.String() != before.String() || !after.EnabledAt.Equal(*before.EnabledAt) {
		t.Fatal("confirming again changed the setup")
	}
	events.AssertNothingDispatched()
}

func TestConfirmRejectsARecoveryCodeAndAUserWithoutASecret(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	if _, err := twofactor.Create(c.Context(), user); err != nil {
		t.Fatal(err)
	}
	old := recoveryCodes(t, c, user)

	if confirmed, _ := twofactor.Confirm(c.Context(), user, "AAAAAAAA"); confirmed {
		t.Fatalf("confirmed with an old recovery code %v", old)
	}
	stranger := seedUser(t, c)
	if confirmed, err := twofactor.Confirm(c.Context(), stranger, "123456"); confirmed || err != nil {
		t.Fatalf("a user without a row confirmed = %v, err = %v", confirmed, err)
	}
}

func TestConfirmAfterCreatingAgainNeedsTheNewSecret(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))
	if _, err := twofactor.Create(c.Context(), user); err != nil {
		t.Fatal(err)
	}

	// The old secret's code is not the new secret's one.
	if confirmed, _ := twofactor.Confirm(c.Context(), user, "716347"); confirmed {
		t.Fatal("the old code confirmed the new secret")
	}
	if confirmed, _ := twofactor.Confirm(c.Context(), user, codeNow(t, c, user, 0)); !confirmed {
		t.Fatal("the new code did not confirm")
	}
}

func TestValidateAcceptsTotpAndRecoveryCodes(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	ctx := c.Context()

	if valid, _ := twofactor.Validate(ctx, user, codeNow(t, c, user, 0), true); !valid {
		t.Fatal("a TOTP code failed")
	}
	if valid, _ := twofactor.Validate(ctx, user, "", true); valid {
		t.Fatal("an empty code passed")
	}
	if valid, _ := twofactor.Validate(ctx, user, "NOTACODE", true); valid {
		t.Fatal("a wrong code passed")
	}
	code := recoveryCodes(t, c, user)[0]
	if valid, _ := twofactor.Validate(ctx, user, code, false); valid {
		t.Fatal("a recovery code passed while excluded")
	}
	if valid, _ := twofactor.Validate(ctx, user, code, true); !valid {
		t.Fatal("a recovery code failed")
	}
	if valid, _ := twofactor.Validate(ctx, user, code, true); valid {
		t.Fatal("a recovery code worked twice")
	}
	if len(recoveryCodes(t, c, user)) != 9 {
		t.Fatalf("unused codes = %d, want 9", len(recoveryCodes(t, c, user)))
	}
}

func TestRecoveryCodesIgnoreCase(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	code := recoveryCodes(t, c, user)[0]
	lower := []byte(code)
	for i := range lower {
		if lower[i] >= 'A' && lower[i] <= 'Z' {
			lower[i] += 'a' - 'A'
		}
	}

	if valid, _ := twofactor.Validate(c.Context(), user, string(lower), true); !valid {
		t.Fatalf("the code %q in lowercase failed", code)
	}
}

func TestRecoveryCodesAreUpperCaseLettersAndDigitsOfTheConfiguredShape(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.Recovery.Codes, cfg.Recovery.Length = 13, 7 })
	user := enroll(t, c)

	codes, _ := twofactor.RecoveryCodes(c.Context(), user)
	if len(codes) != 13 {
		t.Fatalf("codes = %d, want 13", len(codes))
	}
	for _, code := range codes {
		if len(code.Code) != 7 || code.Code != strings.ToUpper(code.Code) || code.UsedAt != nil {
			t.Fatalf("code = %+v", code)
		}
	}
}

func TestACustomRecoveryGeneratorReceivesTheLengthTheIterationAndTheAmount(t *testing.T) {
	var calls [][3]int
	c := newApp(t, func(cfg *twofactor.Config) {
		cfg.Recovery.Generator = func(length, iteration, amount int) string {
			calls = append(calls, [3]int{length, iteration, amount})

			return "foo"
		}
	})
	user := enroll(t, c)

	if len(calls) != 10 || calls[0] != [3]int{8, 1, 10} || calls[9] != [3]int{8, 10, 10} {
		t.Fatalf("calls = %v", calls)
	}
	if codes, _ := twofactor.RecoveryCodes(c.Context(), user); codes[3].Code != "foo" {
		t.Fatalf("codes = %v", codes)
	}
}

func TestGenerateRecoveryCodesReplacesTheSet(t *testing.T) {
	c := newApp(t)
	events := ourEvents(c)
	user := enroll(t, c)
	old := recoveryCodes(t, c, user)[0]

	fresh, err := twofactor.GenerateRecoveryCodes(c.Context(), user)
	if err != nil || len(fresh) != 10 {
		t.Fatalf("codes = %d, err = %v", len(fresh), err)
	}
	if valid, _ := twofactor.Validate(c.Context(), user, old, true); valid {
		t.Fatal("an old code still works")
	}
	if valid, _ := twofactor.Validate(c.Context(), user, fresh[0].Code, true); !valid {
		t.Fatal("a new code does not work")
	}
	events.AssertDispatchedTimes[twofactor.RecoveryCodesGenerated[User]](2)
}

func TestDepletedIsDispatchedOnceAfterTheLastCode(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.Recovery.Codes = 2 })
	events := ourEvents(c)
	user := enroll(t, c)
	codes := recoveryCodes(t, c, user)

	_, _ = twofactor.Validate(c.Context(), user, codes[0], true)
	events.AssertNotDispatched[twofactor.RecoveryCodesDepleted[User]]()
	_, _ = twofactor.Validate(c.Context(), user, codes[1], true)
	events.AssertDispatchedTimes[twofactor.RecoveryCodesDepleted[User]](1)
	_, _ = twofactor.Validate(c.Context(), user, codes[1], true)
	events.AssertDispatchedTimes[twofactor.RecoveryCodesDepleted[User]](1)
}

func TestARecoveryCodeIsUsedOnceByTwoCopiesOfTheRow(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	first, _ := twofactor.Load(c.Context(), user)
	second, _ := twofactor.Load(c.Context(), user)
	code := recoveryCodes(t, c, user)[0]

	usedFirst, _, err := twofactor.UseRecoveryCode(c.Context(), first, code)
	usedSecond, _, err2 := twofactor.UseRecoveryCode(c.Context(), second, code)

	if !usedFirst || usedSecond || err != nil || err2 != nil {
		t.Fatalf("first = %v (%v), second = %v (%v)", usedFirst, err, usedSecond, err2)
	}
}

func TestParallelRequestsUseARecoveryCodeOnce(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	code := recoveryCodes(t, c, user)[0]

	var wins int
	var mutex sync.Mutex
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			row, _ := twofactor.Load(c.Context(), user)
			used, _, _ := twofactor.UseRecoveryCode(c.Context(), row, code)
			mutex.Lock()
			defer mutex.Unlock()
			if used {
				wins++
			}
		})
	}
	group.Wait()

	if wins != 1 {
		t.Fatalf("%d requests used the code, want 1", wins)
	}
}

func TestAUserHasOneRow(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)

	duplicate := twofactor.Authentication{AuthenticatableType: "user", AuthenticatableID: user.AuthIdentifier()}
	err := model.Create(c.Context(), &duplicate)

	if !db.IsUniqueViolation(err) {
		t.Fatalf("err = %v, want a unique violation", err)
	}
}

func TestDifferentUsersHaveTheirOwnRows(t *testing.T) {
	c := newApp(t)
	first := enroll(t, c)
	second := seedUser(t, c)
	_, _ = twofactor.Create(c.Context(), second)

	if enabled, _ := twofactor.IsEnabled(c.Context(), second); enabled {
		t.Fatal("the second user is enabled")
	}
	if enabled, _ := twofactor.IsEnabled(c.Context(), first); !enabled {
		t.Fatal("the first user is not enabled")
	}
	c.AssertDatabaseCount("two_factor_authentications", 2)
}
