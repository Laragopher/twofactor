package twofactor_test

import (
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	"github.com/laragopher/twofactor"
)

// addDevice adds the device of a browser as the user and returns the token the browser got.
func addDevice(t *testing.T, c *laraveltest.Client, user *User) string {
	t.Helper()
	response := c.ActingAs(user).Post("/safe/add", nil).AssertOK().AssertCookiePresent("_2fa_remember")

	return response.Cookie("_2fa_remember").Value
}

func TestASafeDeviceStoresTheHashOfItsTokenTheIPAndTheTime(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	response := c.ActingAs(user).WithIP("203.0.113.7").Post("/safe/add", nil).AssertOK()
	token := response.Cookie("_2fa_remember").Value

	devices, err := twofactor.SafeDevices(c.Context(), user)
	if err != nil || len(devices) != 1 {
		t.Fatalf("devices = %v, err = %v", devices, err)
	}
	device := devices[0]
	if len(token) != 100 || len(device.Remember) != 64 || device.Remember == token {
		t.Fatalf("the token has %d characters and is stored as %q", len(token), device.Remember)
	}
	if device.IP != "203.0.113.7" || device.AddedAt != c.Now().Unix() {
		t.Fatalf("device = %+v", device)
	}
	response.AssertCookiePresent("_2fa_remember")
}

func TestOnlyTheBrowserThatHoldsTheTokenIsASafeDevice(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	token := addDevice(t, c, user)

	c.ActingAs(user).Get("/safe/check").AssertSee("true")
	c.ActingAs(user).WithIP("198.51.100.1").Get("/safe/check").AssertSee("true")
	c.NewBrowser().ActingAs(user).WithCookie("_2fa_remember", token).Get("/safe/check").AssertSee("true")
	c.NewBrowser().ActingAs(user).Get("/safe/check").AssertSee("false")
	c.NewBrowser().ActingAs(user).WithCookie("_2fa_remember", "wrong").Get("/safe/check").AssertSee("false")
}

func TestTheStoredHashIsNotAValidToken(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	addDevice(t, c, user)
	devices, _ := twofactor.SafeDevices(c.Context(), user)

	c.NewBrowser().ActingAs(user).WithCookie("_2fa_remember", devices[0].Remember).Get("/safe/check").AssertSee("false")
}

func TestASafeDeviceExpiresAfterTheConfiguredDays(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	addDevice(t, c, user)

	c.Travel(14*24*time.Hour - time.Second)
	c.ActingAs(user).Get("/safe/check").AssertSee("true")
	c.Travel(2 * time.Second)
	c.ActingAs(user).Get("/safe/check").AssertSee("false")
}

func TestOnlyTheNewestDevicesAreKept(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	var first string
	for i := range 4 {
		token := addDevice(t, c, user)
		if i == 0 {
			first = token
		}
		c.Travel(time.Second)
	}

	devices, _ := twofactor.SafeDevices(c.Context(), user)
	if len(devices) != 3 || devices[0].AddedAt <= devices[1].AddedAt || devices[1].AddedAt <= devices[2].AddedAt {
		t.Fatalf("devices = %+v, want the 3 newest, newest first", devices)
	}
	c.NewBrowser().ActingAs(user).WithCookie("_2fa_remember", first).Get("/safe/check").AssertSee("false")
}

func TestFlushingSafeDevicesForgetsThemAll(t *testing.T) {
	c := newApp(t)
	user := enroll(t, c)
	addDevice(t, c, user)

	if err := twofactor.FlushSafeDevices(c.Context(), user); err != nil {
		t.Fatal(err)
	}
	if devices, _ := twofactor.SafeDevices(c.Context(), user); len(devices) != 0 {
		t.Fatalf("devices = %v", devices)
	}
	c.ActingAs(user).Get("/safe/check").AssertSee("false")

	if err := twofactor.FlushSafeDevices(c.Context(), seedUser(t, c)); err != nil {
		t.Fatalf("flushing a user without a row: %v", err)
	}
}
