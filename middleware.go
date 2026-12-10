package twofactor

import (
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/web"
)

// foreverUntil is the expiry of a confirmation that lasts [Forever]. The session stores numbers as JSON,
// which reads back exactly up to 2^53, so it is the largest safe integer, and not the largest int64.
const foreverUntil = 1<<53 - 1

const (
	// requiredMessage is the payload of the 403 that asks for a code.
	requiredMessage = "Two-Factor Authentication is required."
	// enableMessage is the payload of the 403 that asks to turn two-factor authentication on.
	enableMessage = "You need to enable Two-Factor Authentication."
	// confirmedMessage is the payload of a code that was confirmed.
	confirmedMessage = "The 2FA code has been validated successfully."
)

// RequireEnabled is a middleware that lets through only users with two-factor authentication on. A guest
// passes, as the authentication middleware owns that case. Other users get a redirect to the route named
// Route, "2fa.notice" by default, or a 403 with a JSON message when the request expects JSON. Use it on a route
// with [auth.Session] for the user type U.
type RequireEnabled[U auth.Authenticatable] struct {
	// Route is the name of the route that tells the user to enable two-factor authentication.
	Route string
}

// Handle forwards the request when the user has two-factor authentication on.
func (m RequireEnabled[U]) Handle(r *web.Request, next web.Next) *web.Response {
	user := r.User[U]()
	if user == nil {
		return next(r)
	}
	enabled, err := IsEnabled(r, user)
	switch {
	case err != nil:
		return web.Fail(err)
	case enabled:
		return next(r)
	case r.ExpectsJSON():
		return web.Fail(&web.Error{Status: http.StatusForbidden, Message: enableMessage})
	}

	return web.RedirectRoute(orDefault(m.Route, "2fa.notice"))
}

// ConfirmCode is a middleware that asks users with two-factor authentication on for a code before the route,
// and remembers the answer for [ConfirmConfig.For]. Others pass. Use it on a route with [auth.Session] for
// the user type U. A browser goes to the route named Route, "2fa.confirm" by default, and comes back
// to the page it asked for once the code is right; a request that expects JSON gets a 403.
type ConfirmCode[U auth.Authenticatable] struct {
	// Route is the name of the route that mounts [ConfirmForm] and [ConfirmHandler].
	Route string
	// Force asks for the code even when it was confirmed recently.
	Force bool
}

// Handle forwards the request when no code is due.
func (m ConfirmCode[U]) Handle(r *web.Request, next web.Next) *web.Response {
	user := r.User[U]()
	if user == nil {
		return next(r)
	}
	enabled, err := IsEnabled(r, user)
	cfg := From(r)
	switch {
	case err != nil:
		return web.Fail(err)
	case !enabled || !m.Force && confirmedRecently(r, cfg):
		return next(r)
	case r.ExpectsJSON():
		return web.Fail(&web.Error{Status: http.StatusForbidden, Message: requiredMessage})
	}

	if r.Method == http.MethodGet {
		r.Session().Put(cfg.Confirm.Key+".intended", r.FullURL())
	}

	return web.RedirectRoute(orDefault(m.Route, "2fa.confirm"))
}

// orDefault returns value, or fallback when it is empty.
func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}

	return value
}

// confirmedRecently reports whether the session confirmed a code that has not expired.
func confirmedRecently(r *web.Request, cfg Config) bool {
	until, ok := r.Session().Value[int64](cfg.Confirm.Key + ".confirm.expires_at")

	return ok && until >= date.Now(r).Unix()
}

// ConfirmForm shows the "twofactor::confirm" view, which asks the user for a code. Mount it with GET on the
// route that [ConfirmCode] sends users to.
func ConfirmForm(*web.Request) *web.Response {
	return web.View("twofactor::confirm", nil)
}

// ConfirmHandler returns the handler that checks the "2fa_code" input of the logged-in user, a TOTP or a
// recovery code, under the rate limit. Mount it with POST next to [ConfirmForm]. A wrong code fails like a
// validation error on the "2fa_code" field. A right one is remembered in the session for [ConfirmConfig.For],
// and answers a JSON message when the request expects JSON, or else redirects to the page that [ConfirmCode]
// intercepted, or to "/".
func ConfirmHandler[U auth.Authenticatable]() web.Handler {
	return func(r *web.Request) *web.Response {
		user := r.User[U]()
		if user == nil {
			return web.Fail(auth.ErrUnauthenticated)
		}

		result, err := Verify(r, user)
		switch {
		case err != nil:
			return web.Fail(err)
		case result.Outcome != Passed:
			return web.Invalid("2fa_code", invalidCode)
		}

		cfg := From(r)
		until := int64(foreverUntil)
		if cfg.Confirm.For != Forever {
			until = date.Now(r).Add(cfg.Confirm.For).Unix()
		}
		r.Session().Put(cfg.Confirm.Key+".confirm.expires_at", until)

		if r.ExpectsJSON() {
			return web.JSON(map[string]string{"message": confirmedMessage})
		}
		intended, ok := r.Session().Pull[string](cfg.Confirm.Key + ".intended")
		if !ok || intended == "" {
			intended = "/"
		}

		return web.Redirect(intended)
	}
}

// Notice returns the handler of the page that [RequireEnabled] sends users to: the "twofactor::notice" view,
// with a link to url, the page where the user enables two-factor authentication. The link is left out when url
// is empty. Mount it with GET on the route named by [RequireEnabled.Route].
func Notice(url string) web.Handler {
	return func(*web.Request) *web.Response {
		return web.View("twofactor::notice", struct{ URL string }{url})
	}
}
