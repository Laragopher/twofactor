package twofactor

import (
	"strings"
	"time"

	"github.com/laragopher/metamodel"
)

// Forever is the value of [ConfirmConfig.For] that never asks for a code again after one was confirmed.
const Forever time.Duration = -1

// Config holds every setting of the package. Each application changes the defaults with the functions it
// gives to [New]. Only the issuer reads the environment: TWOFACTOR_ISSUER.
type Config struct {
	// Issuer names the application in the authenticator app. It is the application name by default;
	// TWOFACTOR_ISSUER sets it. A user type can override it with [UserIssuer].
	Issuer string
	// Table is the name of the table that holds the rows. It is "two_factor_authentications" by default.
	// The model reads it once per process, so every application of a process must use the same name.
	Table string
	// Morph is the kind of the authenticatable_id column the migration creates. It is [metamodel.MorphID]
	// by default, like the numeric key of the PHP package. Use [metamodel.MorphUUID] or
	// [metamodel.MorphULID] for users with such keys, or [metamodel.MorphString] for any other text key.
	Morph metamodel.Morph
	// CacheStore is the cache store that holds the used codes. It is empty by default, which means the
	// default cache.
	CacheStore string
	// CachePrefix starts the cache key of each used code. It is "2fa.code" by default.
	CachePrefix string
	// Recovery configures the recovery codes.
	Recovery RecoveryConfig
	// SafeDevices configures the devices that skip the code for some days.
	SafeDevices SafeDevicesConfig
	// RateLimit configures the limit of code attempts.
	RateLimit RateLimitConfig
	// Confirm configures the confirmation of a code on routes.
	Confirm ConfirmConfig
	// Login configures the login flow of [Attempt] and [Complete].
	Login LoginConfig
	// SecretLength is the number of random bytes of a new shared secret. It is 20 by default, and at least
	// 16, the 128 bits that RFC 4226 asks for.
	SecretLength int
	// TOTP is copied into each row when its secret is created, so a change only affects new secrets.
	TOTP TOTPConfig
	// QR configures the SVG of the QR code.
	QR QRConfig
}

// RecoveryConfig configures the recovery codes.
type RecoveryConfig struct {
	// Enabled makes [Enable] generate recovery codes. It is true by default.
	Enabled bool
	// Codes is how many codes a set holds. It is 10 by default.
	Codes int
	// Length is how many characters a code has. It is 8 by default.
	Length int
	// Generator makes the code number iteration (from 1) of amount, of the given length. It is an uppercase
	// random text of letters and digits by default.
	Generator func(length, iteration, amount int) string
}

// SafeDevicesConfig configures the devices that skip the code for some days.
type SafeDevicesConfig struct {
	// Enabled turns the feature on. It is false by default.
	Enabled bool
	// Cookie is the name of the cookie that holds the device token. It is "_2fa_remember" by default.
	Cookie string
	// Max is how many devices a user keeps; the oldest are dropped. It is 3 by default.
	Max int
	// Days is how long a device skips the code. It is 14 by default.
	Days int
}

// RateLimitConfig configures the limit of code attempts per user.
type RateLimitConfig struct {
	// MaxAttempts is how many codes a user may try within Decay. Zero turns the limit off. It is 5 by
	// default: the PHP package leaves it off, but a 6-digit code is open to brute force without it.
	MaxAttempts int
	// Decay is the time that gives all the attempts back. It is one minute by default. The framework
	// returns attempts one by one, as a token bucket, not all at the end of Decay.
	Decay time.Duration
}

// ConfirmConfig configures the confirmation of a code on routes.
type ConfirmConfig struct {
	// Key starts the session keys of the package. It is "_2fa" by default.
	Key string
	// For is how long a confirmation lasts. It is 3 hours by default; [Forever] never expires.
	For time.Duration
}

// LoginConfig configures the login flow of [Attempt] and [Complete].
type LoginConfig struct {
	// Key is the session key of the login waiting for a code. It is "_2fa_login" by default.
	Key string
	// TTL is how long a login waits for its code. It is 5 minutes by default.
	TTL time.Duration
}

// TOTPConfig is the TOTP setup that a new row copies.
type TOTPConfig struct {
	// Digits is the length of a code, from 1 to 10. It is 6 by default.
	Digits int
	// Seconds is the period of a code. It is 30 by default.
	Seconds int
	// Window is how many past periods a code stays valid. It is 1 by default.
	Window int
	// Algorithm is "sha1", "sha256" or "sha512", in any case. It is "sha1" by default.
	Algorithm string
}

// QRConfig configures the SVG of the QR code.
type QRConfig struct {
	// Size is the width and height of the SVG. It is 400 by default.
	Size int
	// Margin is the empty border, in modules. It is 4 by default.
	Margin int
}

// defaults returns the settings of the package before the environment and the application change them.
func defaults() Config {
	return Config{
		Table:        "two_factor_authentications",
		Morph:        metamodel.MorphID,
		CachePrefix:  "2fa.code",
		Recovery:     RecoveryConfig{Enabled: true, Codes: 10, Length: 8},
		SafeDevices:  SafeDevicesConfig{Cookie: "_2fa_remember", Max: 3, Days: 14},
		RateLimit:    RateLimitConfig{MaxAttempts: 5, Decay: time.Minute},
		Confirm:      ConfirmConfig{Key: "_2fa", For: 3 * time.Hour},
		Login:        LoginConfig{Key: "_2fa_login", TTL: 5 * time.Minute},
		SecretLength: 20,
		TOTP:         TOTPConfig{Digits: 6, Seconds: 30, Window: 1, Algorithm: "sha1"},
		QR:           QRConfig{Size: 400, Margin: 4},
	}
}

// validate checks the settings and returns a [*ConfigError] naming the first mistake. It also writes the
// normalized morph and algorithm.
func (c *Config) validate() error {
	morph, err := metamodel.ParseMorph(string(c.Morph))
	c.Morph = morph
	c.TOTP.Algorithm = strings.ToLower(c.TOTP.Algorithm)

	switch {
	case c.Table == "":
		return &ConfigError{"Table", "must not be empty"}
	case err != nil:
		return &ConfigError{"Morph", err.Error()}
	case c.CachePrefix == "":
		return &ConfigError{"CachePrefix", "must not be empty"}
	case c.Recovery.Enabled && (c.Recovery.Codes < 1 || c.Recovery.Length < 1):
		return &ConfigError{"Recovery", "needs at least 1 code of at least 1 character"}
	case c.SafeDevices.Cookie == "" || c.SafeDevices.Max < 1 || c.SafeDevices.Days < 1:
		return &ConfigError{"SafeDevices", "needs a cookie name, at least 1 device and at least 1 day"}
	case c.RateLimit.MaxAttempts < 0 || c.RateLimit.MaxAttempts > 0 && c.RateLimit.Decay < time.Millisecond:
		return &ConfigError{"RateLimit", "needs no negative attempts and, with a limit, a Decay of at least a millisecond"}
	case c.Confirm.Key == "" || c.Confirm.For == 0 || c.Confirm.For < Forever:
		return &ConfigError{"Confirm", "needs a key and a positive For, or Forever"}
	case c.Login.Key == "" || c.Login.TTL <= 0:
		return &ConfigError{"Login", "needs a key and a positive TTL"}
	case c.SecretLength < 16:
		return &ConfigError{"SecretLength", "must be at least 16 bytes"}
	case c.TOTP.Digits < 1 || c.TOTP.Digits > 10:
		return &ConfigError{"TOTP.Digits", "must be from 1 to 10"}
	case c.TOTP.Seconds < 1 || c.TOTP.Window < 0:
		return &ConfigError{"TOTP", "needs a Seconds of at least 1 and no negative Window"}
	case newHash(c.TOTP.Algorithm) == nil:
		return &ConfigError{"TOTP.Algorithm", `must be "sha1", "sha256" or "sha512"`}
	case c.QR.Size < 1 || c.QR.Margin < 0:
		return &ConfigError{"QR", "needs a Size of at least 1 and no negative Margin"}
	}

	return nil
}
