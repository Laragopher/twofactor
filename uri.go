package twofactor

import (
	"strconv"
	"strings"
)

// String returns the shared secret in Base32, to type it by hand.
func (a *Authentication) String() string { return a.SharedSecret.Value }

// GroupedString returns the shared secret in groups of four characters, like "KS72 XBTN", to type it by hand.
func (a *Authentication) GroupedString() string {
	secret := a.SharedSecret.Value
	groups := make([]string, 0, len(secret)/4+1)
	for len(secret) > 4 {
		groups, secret = append(groups, secret[:4]), secret[4:]
	}

	return strings.Join(append(groups, secret), " ")
}

// URI returns the otpauth URI that authenticator apps read, with the issuer, the label, the secret, the
// algorithm, the digits and the period. The PHP package left the period out, so a row with another period
// than 30 seconds made codes that never matched.
func (a *Authentication) URI() string {
	issuer, _, _ := strings.Cut(a.Label, ":")

	return "otpauth://totp/" + escape(a.Label) +
		"?issuer=" + escape(issuer) +
		"&label=" + escape(a.Label) +
		"&secret=" + escape(a.SharedSecret.Value) +
		"&algorithm=" + strings.ToUpper(a.Algorithm) +
		"&digits=" + strconv.Itoa(a.Digits) +
		"&period=" + strconv.Itoa(a.Seconds)
}

// escape percent-encodes everything but the unreserved characters of RFC 3986, so a space is %20 and not +,
// and ":" and "@" are encoded. The standard library has no function for it.
func escape(text string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"

	var escaped strings.Builder
	for _, b := range []byte(text) {
		if strings.IndexByte(unreserved, b) >= 0 {
			escaped.WriteByte(b)

			continue
		}
		escaped.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(b)+0x100, 16)[1:]))
	}

	return escaped.String()
}
