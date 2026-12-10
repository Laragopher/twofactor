package twofactor

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/date"
)

// newHash returns the constructor of a supported algorithm, or nil.
func newHash(algorithm string) func() hash.Hash {
	switch algorithm {
	case "sha1":
		return sha1.New
	case "sha256":
		return sha256.New
	case "sha512":
		return sha512.New
	}

	return nil
}

// MakeCode returns the code of the instant at, moved by offset periods: negative is the past. It follows
// RFC 6238 over the shared secret, and returns an error when the secret is not Base32 or the algorithm is
// not supported.
func (a *Authentication) MakeCode(at time.Time, offset int) (string, error) {
	newer := newHash(a.Algorithm)
	if newer == nil {
		return "", &ConfigError{"TOTP.Algorithm", fmt.Sprintf("is %q, which is not supported", a.Algorithm)}
	}
	key, err := base32.StdEncoding.DecodeString(strings.ToUpper(a.SharedSecret.Value))
	if err != nil {
		return "", fmt.Errorf("twofactor: the shared secret is not Base32: %w", err)
	}

	// The counter is the number of whole periods since the epoch, as 8 big-endian bytes (RFC 4226).
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/int64(a.Seconds)+int64(offset)))
	mac := hmac.New(newer, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)

	// Dynamic truncation: the low nibble of the last byte picks 4 bytes, whose top bit is dropped.
	start := sum[len(sum)-1] & 0x0f
	number := uint64(binary.BigEndian.Uint32(sum[start:start+4]) & 0x7fffffff)
	modulus := uint64(1)
	for range a.Digits {
		modulus *= 10
	}

	return fmt.Sprintf("%0*d", a.Digits, number%modulus), nil
}

// ValidateCode reports whether code is the code of the current period or of one of the Window periods before
// it, and claims it, so the same code is accepted once. Two requests that race for the same code cannot both
// win. It does not look at recovery codes or at the rate limit.
func (a *Authentication) ValidateCode(ctx context.Context, code string) (bool, error) {
	cfg := From(ctx)
	store := cache.From(ctx)
	if cfg.CacheStore != "" {
		store = cache.Use(cfg.CacheStore)
	}
	key := cfg.CachePrefix + "|" + strconv.FormatInt(a.ID, 10) + "|" + code

	if used, err := store.Has(ctx, key); err != nil || used {
		return false, err
	}

	now := date.Now(ctx)
	matched := false
	for past := range a.Window + 1 {
		expected, err := a.MakeCode(now, -past)
		if err != nil {
			return false, err
		}
		// No early exit, so the time does not tell which period matched.
		matched = subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 || matched
	}
	if !matched {
		return false, nil
	}

	// The claim lasts until the end of the last period in which the code could still be valid.
	period := int64(a.Seconds)
	expiry := time.Unix((now.Unix()/period+int64(a.Window)+1)*period, 0)

	return store.Add(ctx, key, true, expiry.Sub(now))
}
