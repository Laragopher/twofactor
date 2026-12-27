# Two-Factor Authentication

[![Tests](https://github.com/Laragopher/twofactor/actions/workflows/tests.yml/badge.svg?branch=0.x)](https://github.com/Laragopher/twofactor/actions/workflows/tests.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/laragopher/twofactor.svg)](https://pkg.go.dev/github.com/laragopher/twofactor)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Laragopher/twofactor)](go.mod)
[![License](https://img.shields.io/github/license/Laragopher/twofactor)](LICENSE.md)

On-premises TOTP (RFC 6238) two-factor authentication for Laravel Go: codes, recovery codes, safe devices, a two-step login, middleware and a validation rule.

```go
row, err := twofactor.Create(ctx, &user) // new secret, saved disabled
svg, err := row.QR(ctx)                  // show it, then ask for a code
ok, err := twofactor.Confirm(ctx, &user, code)
```

## Keep this package free

[![](https://raw.githubusercontent.com/Laragear/TwoFactor/HEAD/.github/assets/support.png)](https://github.com/sponsors/DarkGhostHunter)

Your support allows me to keep this package free, up-to-date and maintainable. Alternatively, you can **spread the word on social media**.

## Requirements

* Go 1.27 or later
* Laravel Go (`go.laravel.com`) v0.7.0
* A database with one table for the rows, and a cache (the default one is fine) for the used codes

## Installation

```shell
go get github.com/laragopher/twofactor
```

List the package in your application options. It runs its migration with the application's own and registers the `twofactor::` views:

```go
import (
	laravel "go.laravel.com"

	"github.com/laragopher/twofactor"
)

app, err := laravel.New(laravel.Options{
	Packages: []laravel.Package{twofactor.New()},
})
```

The table is `two_factor_authentications`. Its `authenticatable_id` column is the numeric morph key of the PHP package. For users with UUID or ULID keys, set `Morph` to `metamodel.MorphUUID` or `metamodel.MorphULID`. For users with any other text key, such as a slug or a username, set it to `metamodel.MorphString` (needs `metamodel` v0.1.1 or later).

Your user type must implement `auth.Authenticatable` with value receivers, and the label of the authenticator app needs an identifier, usually the email:

```go
func (u User) TwoFactorIdentifier() string { return u.Email } // twofactor.UserIdentifier
func (u User) TwoFactorIssuer() string     { return "Acme" }  // twofactor.UserIssuer, optional
```

## Configuration

Defaults live in the package. Change them with the functions you give to `twofactor.New`, which run last. Only the issuer reads the environment.

```go
twofactor.New(func(cfg *twofactor.Config) {
	cfg.SafeDevices.Enabled = true
	cfg.RateLimit.MaxAttempts = 10
})
```

| Setting | Source | Default |
|---|---|---|
| `Issuer` | env `TWOFACTOR_ISSUER`, code | the application name |
| `Table` | code | `two_factor_authentications` |
| `Morph` | code | `metamodel.MorphID` |
| `CacheStore` | code | the default cache store |
| `CachePrefix` | code | `2fa.code` |
| `Recovery.Enabled`, `.Codes`, `.Length` | code | `true`, `10`, `8` |
| `Recovery.Generator` | code | uppercase random letters and digits |
| `SafeDevices.Enabled`, `.Cookie`, `.Max`, `.Days` | code | `false`, `_2fa_remember`, `3`, `14` |
| `RateLimit.MaxAttempts`, `.Decay` | code | `5`, `1m` (`0` turns it off) |
| `Confirm.Key`, `.For` | code | `_2fa`, `3h` (`twofactor.Forever`) |
| `Login.Key`, `.TTL` | code | `_2fa_login`, `5m` |
| `SecretLength` | code | `20` bytes (at least 16) |
| `TOTP.Digits`, `.Seconds`, `.Window`, `.Algorithm` | code | `6`, `30`, `1`, `sha1` |
| `QR.Size`, `.Margin` | code | `400`, `4` |

An invalid setting stops the application from starting with a `*twofactor.ConfigError`. `TOTP` is copied into each row when its secret is created, so a change only affects new secrets.

## Enabling two-factor authentication

`Create` gives the user a new random secret, builds the label (`issuer:identifier`) and saves the row disabled. Show the QR code and the secret to type by hand, then ask for a code with `Confirm`:

```go
row, err := twofactor.Create(ctx, &user)

svg, err := row.QR(ctx)    // an SVG document: render it in the page
row.URI()                  // otpauth://totp/Acme%3Ajohn%40example.com?issuer=Acme&...&period=30
row.GroupedString()        // KS72 XBTN 5PEB GX2I ...

confirmed, err := twofactor.Confirm(ctx, &user, form.Code)
```

`Confirm` always checks the code. When it is right and two-factor authentication was off, it turns it on, generates the recovery codes and dispatches the events. `Enable` turns it on without a code. `Disable` deletes the row. `Create` on an enabled user turns it off, with a new secret.

```go
twofactor.IsEnabled(ctx, &user)
twofactor.Validate(ctx, &user, code, true)    // a TOTP code, or a recovery code when the last argument is true
twofactor.RecoveryCodes(ctx, &user)           // []twofactor.RecoveryCode
twofactor.GenerateRecoveryCodes(ctx, &user)   // a new set; the old codes stop working
```

A code is accepted once: using it again, even inside the window, fails. Recovery codes are compared case-insensitively and in constant time, and each works once.

## Logging in

`Attempt` is the first step of a login. It checks the credentials like `auth.Attempt`; a user without two-factor authentication is logged in at once. For the others it keeps in the session only the user ID, the remember flag and an expiry, never the password, and asks for the code. `Complete` is the second step. Both run on a route with `auth.Session`:

```go
route.Post("/login", func(r *web.Request) *web.Response {
	form, err := r.Bind[LoginForm]()
	if err != nil {
		return web.Fail(err)
	}
	result, err := twofactor.Attempt[User](r, form.Email, form.Password, form.Remember)
	if err != nil {
		return web.Fail(err)
	}

	return twofactor.Respond(r, result)
})

route.Post("/login/code", func(r *web.Request) *web.Response {
	result, err := twofactor.Complete[User](r)
	if err != nil { // twofactor.ErrLoginExpired when no login is waiting
		return web.Fail(err)
	}

	return twofactor.Respond(r, result)
})
```

The framework allows five password attempts per minute for each login and client network. After that `Attempt` returns an error that `web.Fail` turns into a response.

The code comes from the `2fa_code` input, and `safe_device` asks to remember the device. `Respond` redirects to the intended page, or shows the `twofactor::login` view, with an error when the code was wrong, or reports the wrong credentials on the `email` field. `result.Outcome` is `Passed`, `CodeRequired`, `CodeInvalid` or `BadCredentials` if you want your own responses.

`Complete` finds the user again by ID with `auth.ModelUsers`, which ignores a custom `auth.Users` of your application, such as one that hides suspended accounts. Pass your provider to use it: `twofactor.Complete[User](r, myUsers)`.

For a login of your own, `Verify(r, &user)` does the check: safe device, the code of the request, rate limit and the new safe device.

### Rate limit

A user may try 5 codes per minute. A sixth attempt fails with a `*rate.TooManyAttemptsError`, which `web.Fail` turns into a 429, even if the code is right. A right code clears the count. The framework's limiter is a token bucket, so attempts come back one by one, not all at once at the end of the minute.

## Safe devices

With `SafeDevices.Enabled`, a user may check "remember this device" at the code form (`safe_device` input), and `Verify`, `Attempt` and `Complete` stop asking for the code in that browser for `Days` days. The cookie holds a random token and the row only its SHA-256, so a leaked row does not hold a usable token. Only the newest `Max` devices are kept.

```go
cookie, err := twofactor.AddSafeDevice(r, &user) // attach with response.WithCookie(cookie)
ok, err := twofactor.IsSafeDevice(r, &user)
err = twofactor.FlushSafeDevices(ctx, &user)
```

## Middleware and handlers

The package registers no routes. Mount what you need:

```go
route.Get("/two-factor/confirm", twofactor.ConfirmForm).Name("2fa.confirm")
route.Post("/two-factor/confirm", twofactor.ConfirmHandler[User]())
route.Get("/two-factor/notice", twofactor.Notice("/two-factor/setup")).Name("2fa.notice")

route.Middleware(auth.Session[User]{}, twofactor.ConfirmCode[User]{}).Get("/billing", billing)
route.Middleware(auth.Session[User]{}, twofactor.RequireEnabled[User]{}).Get("/admin", admin)
```

`RequireEnabled` sends a user without two-factor authentication to the route `2fa.notice` (a 403 with a JSON message when the request expects JSON). `ConfirmCode` asks a user with it for a code, once per `Confirm.For`, and sends the browser to the route `2fa.confirm`, then back to the page it asked for. Set `Route` to name another route, and `Force: true` to ask every time. A confirmation lives in the session, so it ends with the session (`SESSION_LIFETIME`).

Both pass a guest, as the authentication middleware owns that. Put them after `auth.Session`.

## Validation rule

`twofactor.Totp[User]()` fails a field that is not a valid code of the authenticated user, or an unused recovery code. `.ExcludeRecovery()` accepts only TOTP codes, and `.Message(text)` changes the text. A blank field is skipped, so require the field in your form. A number is accepted too, and gets its leading zeros back.

```go
rule.Field(&form.Code, twofactor.Totp[User]())
```

## Events

`Enabled[U]`, `Disabled[U]`, `RecoveryCodesGenerated[U]`, `RecoveryCodesDepleted[U]` and `Failed[U]` carry the `*U` user. Listen with `laravel.Listen`:

```go
laravel.Listen(func(ctx context.Context, e twofactor.Enabled[User]) error { return notify(e.User) })
```

## Views

The package registers `twofactor::login`, `twofactor::confirm` and `twofactor::notice`, in plain HTML with a little inline CSS and no external assets. Override one by putting a file with the same name at `resources/views/vendor/twofactor/` in your application.

## Testing

`twofactor.Authentication.MakeCode(at, offset)` makes the code of any instant, so tests do not need to wait for a period. Move the clock of the test application with `client.Travel`.

## Differences from the PHP package

### Dropped

| PHP feature | Why |
|---|---|
| `Auth2FA` facade and its fluent setters, `guard()` | Replaced by `Attempt`, `Complete` and `Respond`; one session guard per route |
| `Auth::attemptWhen`, `TwoFactor::hasCode`, `hasCodeOrFails` | Laravel Go has no `attemptWhen`; `Verify` replaces them |
| `ThrottleWithTwoFactor` and `ThrottlesTwoFactorCodeController` | Dead and broken in PHP (see bug 2); the rate limit is built in |
| `two-factor:install` and publishing config, views, migrations and translations | No publishing in Laravel Go; the migration runs from the package and views are overridden by name |
| Translations | English only |
| Table customization (`customize()`, `migration()->with()`, `afterUp`, `beforeDown`) | Set `Config.Table` and `Config.Morph`; add your own columns with your own migration |
| `morphOne` relation on the user and its `makeHidden` | The row is found by columns; a user struct is not changed |
| Safe devices saved with a raw token (legacy) | There is no legacy data in Go |
| Dates as text (`'4th february 2020'`) | `MakeCode` takes a `time.Time` |
| Model `toJson()` | `json.Marshal(row.URI())` does the same |
| Factory | Create a row with `Create`; the tests show how to fix a secret |
| Laravel Boost guidelines and skills | Not applicable |
| The framework's `Failed` auth event | Laravel Go dispatches none; `twofactor.Failed` replaces it |
| Bootstrap from a CDN in the views | Inline CSS, so the page works under a strict CSP |
| Credentials in the session between the two steps | Only the user ID, the remember flag and an expiry are kept |

### Fixed bugs

Upstream pull requests (Laragear/TwoFactor, branch 4.x): bugs 1 ([#114](https://github.com/Laragear/TwoFactor/pull/114)), 5 ([#115](https://github.com/Laragear/TwoFactor/pull/115)), 6 ([#116](https://github.com/Laragear/TwoFactor/pull/116)), 9 and 11 ([#117](https://github.com/Laragear/TwoFactor/pull/117)), 7 ([#118](https://github.com/Laragear/TwoFactor/pull/118)), 3 and 4 ([#119](https://github.com/Laragear/TwoFactor/pull/119)), 2 ([#120](https://github.com/Laragear/TwoFactor/pull/120)). Not opened for 8, 10, 12 and 13.

| Bug in PHP | In Go |
|---|---|
| 1. `toUri()` has no `period`, so a row with another period than 30 seconds made codes that never matched | `URI()` always carries `period` |
| 2. The throttle feature is dead: its config key and environment variable do not exist | Not ported; a working per-user rate limit is on by default (bug 8) |
| 5. `confirmTwoFactorAuth()` returns true for any code when two-factor authentication is on | `Confirm` always checks the code |
| 6. Recovery codes are compared in variable time and by case | Compared in constant time, ignoring case |
| 8. No brute-force protection by default: 6 digits and 2 valid codes | 5 attempts per minute per user, on by default |
| 9. The `totp` rule rejects a JSON number and loses leading zeros | `Totp` accepts a number and pads it |
| 10. `enableTwoFactorAuth()` saves twice, so a crash leaves recovery codes on a disabled row | One save |
| 13. The migration default of `window` is 0, not the configured 1 | The column default is the configured window |
| 3, 4 (README errors), 11 (a test that never authenticates), 7 (the facade caches the request) | Not applicable |

### Other changes

* The rate limit is on by default (5 per minute) and is a token bucket, not a fixed window.
* A wrong or missing code is not an error: the functions return an `Outcome`. Only a limit, a database error or an expired login is an `error`.
* The invalid-code text is "The code is invalid or has expired." (the PHP text with a lowercase c), and the rule's default is "The :attribute field is invalid or has expired." (framework wording).
* The QR code is an SVG drawn over `rsc.io/qr` (BSD-3-Clause), not byte for byte the same as the PHP output. It uses the lowest error correction level, like PHP.
* The `authenticatable_type` is the morph name of the user type (`user`), not the PHP class name. Add `func (User) MorphName() string` to read rows of a PHP application.
* The validation window only looks at the current and past periods, as in PHP: a phone whose clock is ahead fails.
* Rows are encrypted with the application key and cipher. A payload made by Laravel with the same key and cipher decrypts in Go.
