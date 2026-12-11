package twofactor_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/schema"

	"github.com/laragopher/metamodel"
	"github.com/laragopher/metatesting"
	"github.com/laragopher/twofactor"
)

func TestTheDefaultsAreTheDocumentedOnes(t *testing.T) {
	c := newApp(t)

	cfg := twofactor.From(c.Context())

	if cfg.Table != "two_factor_authentications" || cfg.Morph != metamodel.MorphID || cfg.Issuer != "Acme" || cfg.CachePrefix != "2fa.code" ||
		!cfg.Recovery.Enabled || cfg.Recovery.Codes != 10 || cfg.Recovery.Length != 8 ||
		cfg.SafeDevices.Enabled || cfg.SafeDevices.Cookie != "_2fa_remember" || cfg.SafeDevices.Max != 3 || cfg.SafeDevices.Days != 14 ||
		cfg.RateLimit.MaxAttempts != 5 || cfg.RateLimit.Decay != time.Minute ||
		cfg.Confirm.Key != "_2fa" || cfg.Confirm.For != 3*time.Hour || cfg.Login.Key != "_2fa_login" || cfg.Login.TTL != 5*time.Minute ||
		cfg.SecretLength != 20 || cfg.TOTP != (twofactor.TOTPConfig{Digits: 6, Seconds: 30, Window: 1, Algorithm: "sha1"}) ||
		cfg.QR != (twofactor.QRConfig{Size: 400, Margin: 4}) {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestAnInvalidSettingStopsTheApplication(t *testing.T) {
	tests := map[string]struct {
		change  func(*twofactor.Config)
		setting string
	}{
		"empty table":           {func(c *twofactor.Config) { c.Table = "" }, "Table"},
		"unknown morph":         {func(c *twofactor.Config) { c.Morph = "bogus" }, "Morph"},
		"empty cache prefix":    {func(c *twofactor.Config) { c.CachePrefix = "" }, "CachePrefix"},
		"no recovery codes":     {func(c *twofactor.Config) { c.Recovery.Codes = 0 }, "Recovery"},
		"no recovery length":    {func(c *twofactor.Config) { c.Recovery.Length = 0 }, "Recovery"},
		"no cookie":             {func(c *twofactor.Config) { c.SafeDevices.Cookie = "" }, "SafeDevices"},
		"no devices":            {func(c *twofactor.Config) { c.SafeDevices.Max = 0 }, "SafeDevices"},
		"no days":               {func(c *twofactor.Config) { c.SafeDevices.Days = 0 }, "SafeDevices"},
		"negative attempts":     {func(c *twofactor.Config) { c.RateLimit.MaxAttempts = -1 }, "RateLimit"},
		"no decay":              {func(c *twofactor.Config) { c.RateLimit.Decay = 0 }, "RateLimit"},
		"no confirm key":        {func(c *twofactor.Config) { c.Confirm.Key = "" }, "Confirm"},
		"zero confirm time":     {func(c *twofactor.Config) { c.Confirm.For = 0 }, "Confirm"},
		"negative confirm":      {func(c *twofactor.Config) { c.Confirm.For = -2 }, "Confirm"},
		"no login key":          {func(c *twofactor.Config) { c.Login.Key = "" }, "Login"},
		"no login time":         {func(c *twofactor.Config) { c.Login.TTL = 0 }, "Login"},
		"short secret":          {func(c *twofactor.Config) { c.SecretLength = 15 }, "SecretLength"},
		"no digits":             {func(c *twofactor.Config) { c.TOTP.Digits = 0 }, "TOTP.Digits"},
		"eleven digits":         {func(c *twofactor.Config) { c.TOTP.Digits = 11 }, "TOTP.Digits"},
		"no period":             {func(c *twofactor.Config) { c.TOTP.Seconds = 0 }, "TOTP"},
		"negative window":       {func(c *twofactor.Config) { c.TOTP.Window = -1 }, "TOTP"},
		"unsupported algorithm": {func(c *twofactor.Config) { c.TOTP.Algorithm = "md5" }, "TOTP.Algorithm"},
		"no QR size":            {func(c *twofactor.Config) { c.QR.Size = 0 }, "QR"},
		"negative QR margin":    {func(c *twofactor.Config) { c.QR.Margin = -1 }, "QR"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			err := metatesting.Start(t, nil, twofactor.New(test.change))

			var invalid *twofactor.ConfigError
			if !errors.Is(err, twofactor.ErrInvalidConfig) || !errors.As(err, &invalid) || invalid.Setting != test.setting ||
				!strings.Contains(err.Error(), "twofactor: Config."+test.setting+" ") {
				t.Fatalf("err = %v, want an invalid %s", err, test.setting)
			}
		})
	}
}

func TestSettingsThatTurnAFeatureOffAreValid(t *testing.T) {
	err := metatesting.Start(t, nil, twofactor.New(func(cfg *twofactor.Config) {
		cfg.Recovery = twofactor.RecoveryConfig{}
		cfg.RateLimit = twofactor.RateLimitConfig{}
		cfg.Morph = ""
		cfg.TOTP.Algorithm = "SHA512"
	}))

	if err != nil {
		t.Fatal(err)
	}
}

func TestTheTableNameCannotChangeAfterTheModelReadItsName(t *testing.T) {
	_ = twofactor.Authentication{}.TableName()

	err := metatesting.Start(t, nil, twofactor.New(func(cfg *twofactor.Config) { cfg.Table = "other_table" }))

	if !errors.Is(err, metamodel.ErrTableInUse) {
		t.Fatalf("err = %v, want ErrTableInUse", err)
	}
}

func TestTheMigrationCreatesTheTable(t *testing.T) {
	c := newApp(t)

	columns, err := schema.Columns(c.Context(), "two_factor_authentications")
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]string{}
	for _, column := range columns {
		types[column.Name] = column.Type
	}
	for _, name := range []string{
		"id", "authenticatable_type", "authenticatable_id", "shared_secret", "enabled_at", "label", "digits", "seconds", "window",
		"algorithm", "recovery_codes", "recovery_codes_generated_at", "safe_devices", "created_at", "updated_at",
	} {
		if _, found := types[name]; !found {
			t.Errorf("the table has no column %s: %v", name, types)
		}
	}
	if unique, _ := schema.HasUnique(c.Context(), "two_factor_authentications", "two_factor_authenticatable_unique"); !unique {
		t.Error("the unique index of the user is missing")
	}
	if index, _ := schema.HasIndex(c.Context(), "two_factor_authentications", "two_factor_authenticatable_index"); !index {
		t.Error("the index of the morph is missing")
	}
}

func TestTheMorphKindChoosesTheTypeOfTheIdentifierColumn(t *testing.T) {
	kinds := map[metamodel.Morph]string{}
	for _, kind := range []metamodel.Morph{metamodel.MorphID, metamodel.MorphUUID} {
		c := newApp(t, func(cfg *twofactor.Config) { cfg.Morph = kind })
		columns, err := schema.Columns(c.Context(), "two_factor_authentications")
		if err != nil {
			t.Fatal(err)
		}
		for _, column := range columns {
			if column.Name == "authenticatable_id" {
				kinds[kind] = column.Type
			}
		}
	}

	if kinds[metamodel.MorphID] == "" || kinds[metamodel.MorphID] == kinds[metamodel.MorphUUID] {
		t.Fatalf("column types by morph = %v, want two different ones", kinds)
	}
}

// Handle is a user whose identifier is text, not a number.
type Handle struct{ Name string }

func (u Handle) AuthIdentifier() string      { return u.Name }
func (Handle) AuthPassword() string          { return "" }
func (Handle) AuthRememberToken() string     { return "" }
func (u Handle) TwoFactorIdentifier() string { return u.Name + "@example.com" }
func (Handle) TableName() string             { return "users" }

func TestAStringMorphCreatesATextColumnAndEnablesAUserWithATextIdentifier(t *testing.T) {
	types := map[metamodel.Morph]string{}
	for _, kind := range []metamodel.Morph{metamodel.MorphID, metamodel.MorphString} {
		c := newApp(t, func(cfg *twofactor.Config) { cfg.Morph = kind })
		columns, err := schema.Columns(c.Context(), "two_factor_authentications")
		if err != nil {
			t.Fatal(err)
		}
		for _, column := range columns {
			if column.Name == "authenticatable_id" {
				types[kind] = column.Type
			}
		}
		if kind != metamodel.MorphString {
			continue
		}

		user := &Handle{Name: "ada"}
		if _, err := twofactor.Create(c.Context(), user); err != nil {
			t.Fatal(err)
		}
		if err := twofactor.Enable(c.Context(), user); err != nil {
			t.Fatal(err)
		}
		if enabled, err := twofactor.IsEnabled(c.Context(), user); err != nil || !enabled {
			t.Fatalf("enabled = %v, err = %v", enabled, err)
		}
		c.AssertDatabaseHas("two_factor_authentications", db.Values{"authenticatable_id": "ada"})
	}

	if types[metamodel.MorphString] == "" || types[metamodel.MorphString] == types[metamodel.MorphID] {
		t.Fatalf("column types by morph = %v, want two different ones", types)
	}
}

func TestOnlyTheIssuerReadsTheEnvironment(t *testing.T) {
	c := newAppEnv(t, map[string]string{"TWOFACTOR_ISSUER": "Staging"})

	if got := twofactor.From(c.Context()).Issuer; got != "Staging" {
		t.Fatalf("issuer = %q", got)
	}
}

var _ laravel.Package = (*twofactor.Package)(nil)
