package twofactor_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/model"

	"github.com/laragopher/twofactor"
)

// vector is one row of the table of RFC 6238, Appendix B.
type vector struct {
	unix                 int64
	sha1, sha256, sha512 string
}

func TestRFC6238AppendixBVectors(t *testing.T) {
	vectors := []vector{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	}
	// The RFC seeds are ASCII text, as long as the output of each hash.
	seeds := map[string]string{
		"sha1":   "12345678901234567890",
		"sha256": "12345678901234567890123456789012",
		"sha512": "1234567890123456789012345678901234567890123456789012345678901234",
	}

	for _, v := range vectors {
		for algorithm, want := range map[string]string{"sha1": v.sha1, "sha256": v.sha256, "sha512": v.sha512} {
			row := &twofactor.Authentication{SharedSecret: crypt.NewEncrypted(encode(seeds[algorithm])), Digits: 8, Seconds: 30, Algorithm: algorithm}
			got, err := row.MakeCode(time.Unix(v.unix, 0), 0)
			if err != nil || got != want {
				t.Errorf("%s at %d = %q, %v, want %q", algorithm, v.unix, got, err, want)
			}
		}
	}
}

func TestMakeCodeKnownCodesOfThePHPPackage(t *testing.T) {
	row := &twofactor.Authentication{SharedSecret: crypt.NewEncrypted(secret), Digits: 6, Seconds: 30, Algorithm: "sha1"}
	tests := []struct {
		name   string
		at     time.Time
		offset int
		want   string
	}{
		{"just before the period", at(2020, 1, 1, 20, 29, 59), 0, "779186"},
		{"the next period", at(2020, 1, 1, 20, 29, 59), 1, "716347"},
		{"start of the period", at(2020, 1, 1, 20, 30, 0), 0, "716347"},
		{"end of the period", at(2020, 1, 1, 20, 30, 29), 0, "716347"},
		{"after the period", at(2020, 1, 1, 20, 30, 31), 0, "133346"},
		{"early morning", at(2020, 1, 1, 1, 1, 1), 0, "818740"},
		{"a date", at(2020, 2, 4, 0, 0, 0), 0, "976814"},
		{"a unix time", time.Unix(1581300000, 0), 0, "566278"},
		{"the past", at(2020, 1, 1, 20, 30, 31), -1, "716347"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got, err := row.MakeCode(test.at, test.offset); err != nil || got != test.want {
				t.Fatalf("code = %q, %v, want %q", got, err, test.want)
			}
		})
	}
}

func TestMakeCodeFailsWhenTheRowIsCorrupt(t *testing.T) {
	tests := map[string]*twofactor.Authentication{
		"an unsupported algorithm":    {SharedSecret: crypt.NewEncrypted(secret), Digits: 6, Seconds: 30, Algorithm: "md5"},
		"a secret that is not Base32": {SharedSecret: crypt.NewEncrypted("not base32!"), Digits: 6, Seconds: 30, Algorithm: "sha1"},
	}

	for name, row := range tests {
		t.Run(name, func(t *testing.T) {
			if code, err := row.MakeCode(time.Now(), 0); err == nil {
				t.Fatalf("code = %q, want an error", code)
			}
		})
	}
}

func TestValidateCodeFailsWhenTheRowIsCorrupt(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	row, _ := twofactor.Load(c.Context(), user)
	row.Algorithm = "md5"

	if valid, err := row.ValidateCode(c.Context(), "123456"); valid || err == nil {
		t.Fatalf("valid = %v, err = %v, want an error", valid, err)
	}
}

func TestSecretHasTheConfiguredLength(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.SecretLength = 32 })
	user := seedUser(t, c)

	row, err := twofactor.Create(c.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(row.String()); got != 56 {
		t.Fatalf("a 32 byte secret has %d Base32 characters, want 56", got)
	}
}

func TestValidateWindowZeroAcceptsOnlyTheCurrentPeriod(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.TOTP.Window = 0 })
	user := enroll(t, c)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))
	ctx := c.Context()

	for _, offset := range []int{-1, 1} {
		if valid, err := twofactor.Validate(ctx, user, codeNow(t, c, user, offset), false); valid || err != nil {
			t.Fatalf("code of period %+d: valid = %v, err = %v", offset, valid, err)
		}
	}
	if valid, err := twofactor.Validate(ctx, user, "716347", false); !valid || err != nil {
		t.Fatalf("code of the period: valid = %v, err = %v", valid, err)
	}
	if valid, _ := twofactor.Validate(ctx, user, "716347", false); valid {
		t.Fatal("the same code was accepted twice")
	}
}

func TestValidateWindowOneAcceptsThePastPeriodButNeverTheFuture(t *testing.T) {
	tests := []struct {
		name string
		now  time.Time
		code string
		want bool
	}{
		{"the future period", at(2020, 1, 1, 20, 29, 59), "716347", false},
		{"its own period", at(2020, 1, 1, 20, 30, 0), "716347", true},
		{"the next period", at(2020, 1, 1, 20, 30, 31), "716347", true},
		{"the end of the next period", at(2020, 1, 1, 20, 30, 59), "716347", true},
		{"two periods later", at(2020, 1, 1, 20, 31, 0), "716347", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := newApp(t)
			user := enroll(t, c)
			c.TravelTo(test.now)

			valid, err := twofactor.Validate(c.Context(), user, test.code, false)
			if valid != test.want || err != nil {
				t.Fatalf("valid = %v, err = %v, want %v", valid, err, test.want)
			}
		})
	}
}

func TestACodeIsAcceptedOnceAcrossTheWholeWindow(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.TOTP.Window = 5 })
	user := enroll(t, c)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))
	code := codeNow(t, c, user, 0)

	if valid, _ := twofactor.Validate(c.Context(), user, code, false); !valid {
		t.Fatal("the first use was refused")
	}
	for _, later := range []time.Duration{30 * time.Second, 150 * time.Second} {
		c.Travel(later)
		if valid, _ := twofactor.Validate(c.Context(), user, code, false); valid {
			t.Fatalf("the code was accepted again %s later", later)
		}
	}
}

func TestACodeCanBeClaimedAgainWhenItsClaimExpired(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.TOTP.Window = 0 })
	user := enroll(t, c)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))
	code := codeNow(t, c, user, 0)
	_, _ = twofactor.Validate(c.Context(), user, code, false)

	// Ten periods later the claim is gone, but the code is far outside the window.
	c.Travel(5 * time.Minute)
	if valid, _ := twofactor.Validate(c.Context(), user, code, false); valid {
		t.Fatal("an old code was accepted")
	}
}

func TestOnlyOneOfManyParallelRequestsClaimsACode(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))
	row, err := twofactor.Load(c.Context(), user)
	if err != nil {
		t.Fatal(err)
	}

	var wins atomic.Int32
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if valid, err := row.ValidateCode(c.Context(), "716347"); valid && err == nil {
				wins.Add(1)
			}
		})
	}
	group.Wait()

	if wins.Load() != 1 {
		t.Fatalf("%d requests claimed the code, want 1", wins.Load())
	}
}

func TestCodesOnAnotherCacheStoreAreKeptThere(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.CacheStore = "memory" })
	user := enroll(t, c)
	c.TravelTo(at(2020, 1, 1, 20, 30, 0))

	if valid, err := twofactor.Validate(c.Context(), user, "716347", false); !valid || err != nil {
		t.Fatalf("valid = %v, err = %v", valid, err)
	}
	if valid, _ := twofactor.Validate(c.Context(), user, "716347", false); valid {
		t.Fatal("the same code was accepted twice")
	}
}

func TestTheAlgorithmIsStoredInLowercase(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.TOTP.Algorithm = "SHA256" })
	user := seedUser(t, c)

	row, err := twofactor.Create(c.Context(), user)
	if err != nil || row.Algorithm != "sha256" {
		t.Fatalf("algorithm = %q, err = %v, want sha256", row.Algorithm, err)
	}
	stored, _ := model.Find[twofactor.Authentication](c.Context(), row.ID)
	if stored.Algorithm != "sha256" {
		t.Fatalf("stored algorithm = %q", stored.Algorithm)
	}
}
