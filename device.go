package twofactor

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"time"

	"go.laravel.com/cookie"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// tokenLength is the length of the token of a safe device.
const tokenLength = 100

// hashToken returns the SHA-256 of a device token, in hexadecimal.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))

	return hex.EncodeToString(sum[:])
}

// deviceOf returns the device with the token the request sent in its cookie, or nil. It compares every
// device in constant time.
func (a *Authentication) deviceOf(r *web.Request, cfg Config) *SafeDevice {
	token := r.CookieValue(cfg.SafeDevices.Cookie)
	if token == "" || a.SafeDevices == nil {
		return nil
	}

	given := hashToken(token)
	var found *SafeDevice
	for i, device := range a.SafeDevices.V {
		if subtle.ConstantTimeCompare([]byte(device.Remember), []byte(given)) == 1 {
			found = &a.SafeDevices.V[i]
		}
	}

	return found
}

// isSafeDevice reports whether the request comes from a device that was added less than the configured days ago.
// The IP is stored, but not compared.
func (a *Authentication) isSafeDevice(r *web.Request, cfg Config) bool {
	device := a.deviceOf(r, cfg)
	if device == nil {
		return false
	}
	expires := time.Unix(device.AddedAt, 0).AddDate(0, 0, cfg.SafeDevices.Days)

	return expires.After(date.Now(r))
}

// addSafeDevice stores the device of the request, keeps the newest [SafeDevicesConfig.Max] ones, and returns
// the cookie that holds the token. The caller attaches it to the response.
func (a *Authentication) addSafeDevice(r *web.Request, cfg Config) (*http.Cookie, error) {
	token := str.Random(tokenLength)
	device := SafeDevice{Remember: hashToken(token), IP: r.IP(), AddedAt: date.Now(r).Unix()}

	// The new device goes first, so cutting the list drops the oldest.
	devices := append([]SafeDevice{device}, a.safeDevices()...)
	a.SafeDevices = &db.JSON[[]SafeDevice]{V: devices[:min(len(devices), cfg.SafeDevices.Max)]}
	if err := store(r, a); err != nil {
		return nil, err
	}

	return cookie.New(cfg.SafeDevices.Cookie, token, time.Duration(cfg.SafeDevices.Days)*24*time.Hour), nil
}

// safeDevices returns the stored devices, newest first.
func (a *Authentication) safeDevices() []SafeDevice {
	if a.SafeDevices == nil {
		return nil
	}

	return a.SafeDevices.V
}
