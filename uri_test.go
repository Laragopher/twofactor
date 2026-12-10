package twofactor_test

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"go.laravel.com/crypt"
	"rsc.io/qr"

	"github.com/laragopher/twofactor"
)

// uriRow is the row of the PHP test that checks the URI.
func uriRow() *twofactor.Authentication {
	return &twofactor.Authentication{
		SharedSecret: crypt.NewEncrypted(secret), Label: "quz:test@foo.com", Digits: 14, Seconds: 30, Algorithm: "sha256",
	}
}

func TestStringAndGroupedString(t *testing.T) {
	row := uriRow()
	if row.String() != secret {
		t.Fatalf("String() = %q", row.String())
	}
	if want := "KS72 XBTN 5PEB GX2I WBMV W44L XHPA Q7L3"; row.GroupedString() != want {
		t.Fatalf("GroupedString() = %q, want %q", row.GroupedString(), want)
	}
	row.SharedSecret = crypt.NewEncrypted("ABCDEF")
	if row.GroupedString() != "ABCD EF" {
		t.Fatalf("GroupedString() = %q", row.GroupedString())
	}
}

func TestURIHasEveryParameterInOrder(t *testing.T) {
	want := "otpauth://totp/quz%3Atest%40foo.com?issuer=quz&label=quz%3Atest%40foo.com&secret=" + secret +
		"&algorithm=SHA256&digits=14&period=30"

	if got := uriRow().URI(); got != want {
		t.Fatalf("URI() = %s, want %s", got, want)
	}
}

func TestURICarriesThePeriodOfARowWithAnotherOne(t *testing.T) {
	row := uriRow()
	row.Seconds = 60

	if !strings.HasSuffix(row.URI(), "&digits=14&period=60") {
		t.Fatalf("URI() = %s, want period=60 at its end", row.URI())
	}
}

func TestURIEncodesASpaceAsPercentTwenty(t *testing.T) {
	row := uriRow()
	row.Label = "foo bar:test@foo.com"

	if got := row.URI(); !strings.Contains(got, "issuer=foo%20bar&") || strings.Contains(got, "+") {
		t.Fatalf("URI() = %s, want issuer=foo%%20bar and no +", got)
	}
}

func TestTheIssuerIsTheApplicationNameByDefaultAndTheEnvironmentOverridesIt(t *testing.T) {
	tests := []struct {
		name   string
		env    map[string]string
		config func(*twofactor.Config)
		want   string
	}{
		{"application name", nil, nil, "Acme:john@example.com"},
		{"environment", map[string]string{"TWOFACTOR_ISSUER": "foo bar"}, nil, "foo bar:john@example.com"},
		{"code over environment", map[string]string{"TWOFACTOR_ISSUER": "foo"}, func(cfg *twofactor.Config) { cfg.Issuer = "baz" }, "baz:john@example.com"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var configure []func(*twofactor.Config)
			if test.config != nil {
				configure = append(configure, test.config)
			}
			c := newAppEnv(t, test.env, configure...)

			row, err := twofactor.Create(c.Context(), seedUser(t, c))
			if err != nil || row.Label != test.want {
				t.Fatalf("label = %q, err = %v, want %q", row.Label, err, test.want)
			}
		})
	}
}

func TestCreateRefusesAnEmptyIssuerOrIdentifier(t *testing.T) {
	c := newApp(t)
	user := seedUser(t, c)

	if _, err := twofactor.Create(c.Context(), &Anonymous{*user}); !errors.Is(err, twofactor.ErrEmptyIssuer) {
		t.Fatalf("err = %v, want ErrEmptyIssuer", err)
	}
	if _, err := twofactor.Create(c.Context(), &Silent{ID: user.ID}); !errors.Is(err, twofactor.ErrEmptyIdentifier) {
		t.Fatalf("err = %v, want ErrEmptyIdentifier", err)
	}
	user.Email = ""
	if _, err := twofactor.Create(c.Context(), user); !errors.Is(err, twofactor.ErrEmptyIdentifier) {
		t.Fatalf("err = %v, want ErrEmptyIdentifier", err)
	}
}

// matrix reads the dark modules of an SVG made by QR, undoing the margin.
func matrix(t *testing.T, svg string, margin int) map[[2]int]bool {
	t.Helper()
	path := regexp.MustCompile(` d="([^"]*)"`).FindStringSubmatch(svg)
	if path == nil {
		t.Fatalf("the SVG has no path: %s", svg)
	}

	modules := map[[2]int]bool{}
	for _, move := range regexp.MustCompile(`M(\d+) (\d+)h1v1h-1z`).FindAllStringSubmatch(path[1], -1) {
		x, _ := strconv.Atoi(move[1])
		y, _ := strconv.Atoi(move[2])
		modules[[2]int{x - margin, y - margin}] = true
	}

	return modules
}

func TestQRDrawsTheModulesOfTheURI(t *testing.T) {
	c := newApp(t)
	row := uriRow()

	svg, err := row.QR(c.Context())
	if err != nil {
		t.Fatal(err)
	}
	code, err := qr.Encode(row.URI(), qr.L)
	if err != nil {
		t.Fatal(err)
	}

	assertMatrix(t, svg, 4, code)
	for _, want := range []string{`width="400" height="400" viewBox="0 0 400 400"`, `fill-rule="evenodd"`, `<rect width="400" height="400" fill="#ffffff"/>`} {
		if !strings.Contains(svg, want) {
			t.Fatalf("the SVG lacks %q", want)
		}
	}
	if want := "scale(" + strconv.FormatFloat(400/float64(code.Size+8), 'f', -1, 64) + ")"; !strings.Contains(svg, want) {
		t.Fatalf("the SVG lacks %q", want)
	}
}

func TestQRUsesTheConfiguredSizeAndMargin(t *testing.T) {
	c := newApp(t, func(cfg *twofactor.Config) { cfg.QR = twofactor.QRConfig{Size: 600, Margin: 10} })
	row := uriRow()

	svg, err := row.QR(c.Context())
	if err != nil {
		t.Fatal(err)
	}
	code, _ := qr.Encode(row.URI(), qr.L)

	if !strings.Contains(svg, `width="600" height="600" viewBox="0 0 600 600"`) {
		t.Fatalf("the size is not 600: %s", svg[:200])
	}
	if want := "scale(" + strconv.FormatFloat(600/float64(code.Size+20), 'f', -1, 64) + ")"; !strings.Contains(svg, want) {
		t.Fatalf("the SVG lacks %q", want)
	}
	assertMatrix(t, svg, 10, code)
}

func TestQRFailsWhenTheURIIsTooLongToEncode(t *testing.T) {
	c := newApp(t)
	row := uriRow()
	row.Label = "quz:" + strings.Repeat("a", 3000)

	if svg, err := row.QR(c.Context()); err == nil {
		t.Fatalf("QR() = %d bytes, want an error", len(svg))
	}
}

// assertMatrix fails the test unless the dark modules of the SVG are exactly the ones of the code.
func assertMatrix(t *testing.T, svg string, margin int, code *qr.Code) {
	t.Helper()
	got, dark := matrix(t, svg, margin), 0
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) != got[[2]int{x, y}] {
				t.Fatalf("module %d,%d differs", x, y)
			}
			if code.Black(x, y) {
				dark++
			}
		}
	}
	if len(got) != dark {
		t.Fatalf("the SVG has %d modules, want %d", len(got), dark)
	}
}
