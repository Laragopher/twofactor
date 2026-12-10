package twofactor

import (
	"context"
	"net/http"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// UserIdentifier is an optional interface of the user type that returns what the authenticator app shows
// for the account, like the email address. Without it, [Create] returns [ErrEmptyIdentifier].
type UserIdentifier interface{ TwoFactorIdentifier() string }

// UserIssuer is an optional interface of the user type that returns the issuer of its label, instead of
// [Config.Issuer].
type UserIssuer interface{ TwoFactorIssuer() string }

// Load returns the row of user, as it is now: call it again after a change. A user without a row gets an
// unsaved disabled one, which holds the TOTP setup of the [Config].
func Load[U auth.Authenticatable](ctx context.Context, user *U) (*Authentication, error) {
	return rowOf(ctx, user)
}

// IsEnabled reports whether user has two-factor authentication on.
func IsEnabled[U auth.Authenticatable](ctx context.Context, user *U) (bool, error) {
	row, err := rowOf(ctx, user)
	if err != nil {
		return false, err
	}

	return row.Enabled(), nil
}

// Create starts the setup for user: it gives the row a new random secret and the label, and saves it
// disabled. Show the [Authentication.QR] and [Authentication.GroupedString] to the user, then call [Confirm].
// Like the PHP package, it turns off an already enabled setup: the recovery codes, the safe devices and the
// confirmation are gone. It returns [ErrEmptyIssuer] or [ErrEmptyIdentifier] when the label cannot be made.
func Create[U auth.Authenticatable](ctx context.Context, user *U) (*Authentication, error) {
	cfg := From(ctx)
	label, err := labelOf(*user, cfg)
	if err != nil {
		return nil, err
	}
	row, err := rowOf(ctx, user)
	if err != nil {
		return nil, err
	}
	if err := row.flush(cfg); err != nil {
		return nil, err
	}
	row.Label = label

	return row, store(ctx, row)
}

// labelOf returns "issuer:identifier" for the account.
func labelOf(user any, cfg Config) (string, error) {
	issuer := cfg.Issuer
	if issued, ok := user.(UserIssuer); ok {
		issuer = issued.TwoFactorIssuer()
	}
	identifier := ""
	if identified, ok := user.(UserIdentifier); ok {
		identifier = identified.TwoFactorIdentifier()
	}

	switch {
	case issuer == "":
		return "", ErrEmptyIssuer
	case identifier == "":
		return "", ErrEmptyIdentifier
	}

	return issuer + ":" + identifier, nil
}

// Enable turns two-factor authentication on for user without checking a code; use [Confirm] when the user
// must prove the secret. When [RecoveryConfig.Enabled], it generates the recovery codes in the same save, and
// dispatches [RecoveryCodesGenerated] and then [Enabled].
func Enable[U auth.Authenticatable](ctx context.Context, user *U) error {
	row, err := rowOf(ctx, user)
	if err != nil {
		return err
	}

	return enable(ctx, user, row)
}

// enable turns the row on and saves it once, with the new recovery codes when they are on, and then dispatches the events.
func enable[U auth.Authenticatable](ctx context.Context, user *U, row *Authentication) error {
	cfg := From(ctx)
	now := date.Now(ctx)
	row.EnabledAt = &now
	if cfg.Recovery.Enabled {
		row.setRecoveryCodes(cfg, now)
	}
	if err := store(ctx, row); err != nil {
		return err
	}

	if cfg.Recovery.Enabled {
		if err := event.Dispatch(ctx, RecoveryCodesGenerated[U]{User: user}); err != nil {
			return err
		}
	}

	return event.Dispatch(ctx, Enabled[U]{User: user})
}

// Disable deletes the row of user, with its secret, recovery codes and safe devices, and dispatches [Disabled]
// even if the user had no row.
func Disable[U auth.Authenticatable](ctx context.Context, user *U) error {
	row, err := rowOf(ctx, user)
	if err != nil {
		return err
	}
	if row.ID != 0 {
		if err := model.Delete(ctx, row); err != nil {
			return err
		}
	}

	return event.Dispatch(ctx, Disabled[U]{User: user})
}

// Confirm checks code against the secret and, when it is right, turns two-factor authentication on. It always
// checks the code, even when it is already on, where the PHP package accepted any text. A right code is
// accepted once, so confirming twice with the same code fails the second time. It does not accept
// recovery codes.
func Confirm[U auth.Authenticatable](ctx context.Context, user *U, code string) (bool, error) {
	row, err := rowOf(ctx, user)
	if err != nil || row.ID == 0 {
		return false, err
	}
	if valid, err := row.ValidateCode(ctx, code); err != nil || !valid {
		return false, err
	}
	if row.Enabled() {
		return true, nil
	}

	return true, enable(ctx, user, row)
}

// Validate reports whether code is a valid TOTP code of user or, when useRecovery is true, an unused recovery
// code, which it then uses. A user without two-factor authentication on never validates. A used recovery code
// that was the last one dispatches [RecoveryCodesDepleted]. It does not apply the rate limit: see [Verify].
func Validate[U auth.Authenticatable](ctx context.Context, user *U, code string, useRecovery bool) (bool, error) {
	row, err := rowOf(ctx, user)
	if err != nil {
		return false, err
	}

	return validate(ctx, user, row, code, useRecovery)
}

// validate checks code against the TOTP of an enabled row and, when useRecovery is true, against its recovery codes.
func validate[U auth.Authenticatable](ctx context.Context, user *U, row *Authentication, code string, useRecovery bool) (bool, error) {
	if !row.Enabled() || code == "" {
		return false, nil
	}
	if valid, err := row.ValidateCode(ctx, code); err != nil || valid {
		return valid, err
	}
	if !useRecovery {
		return false, nil
	}

	used, depleted, err := useRecoveryCode(ctx, row, code)
	if err == nil && depleted {
		err = event.Dispatch(ctx, RecoveryCodesDepleted[U]{User: user})
	}

	return used, err
}

// RecoveryCodes returns the recovery codes of user, used and unused.
func RecoveryCodes[U auth.Authenticatable](ctx context.Context, user *U) ([]RecoveryCode, error) {
	row, err := rowOf(ctx, user)
	if err != nil || row.RecoveryCodes == nil {
		return nil, err
	}

	return row.RecoveryCodes.Value, nil
}

// GenerateRecoveryCodes replaces the recovery codes of user with a new set, saves it and dispatches
// [RecoveryCodesGenerated]. The old codes stop working.
func GenerateRecoveryCodes[U auth.Authenticatable](ctx context.Context, user *U) ([]RecoveryCode, error) {
	row, err := rowOf(ctx, user)
	if err != nil {
		return nil, err
	}
	row.setRecoveryCodes(From(ctx), date.Now(ctx))
	if err := store(ctx, row); err != nil {
		return nil, err
	}

	return row.RecoveryCodes.Value, event.Dispatch(ctx, RecoveryCodesGenerated[U]{User: user})
}

// SafeDevices returns the safe devices of user, newest first.
func SafeDevices[U auth.Authenticatable](ctx context.Context, user *U) ([]SafeDevice, error) {
	row, err := rowOf(ctx, user)
	if err != nil {
		return nil, err
	}

	return row.safeDevices(), nil
}

// AddSafeDevice stores the device of the request as safe for [SafeDevicesConfig.Days], and returns the cookie
// that identifies it. Attach it to the response with [web.Response.WithCookie]. Only the newest
// [SafeDevicesConfig.Max] devices are kept.
func AddSafeDevice[U auth.Authenticatable](r *web.Request, user *U) (*http.Cookie, error) {
	row, err := rowOf(r, user)
	if err != nil {
		return nil, err
	}

	return row.addSafeDevice(r, From(r))
}

// IsSafeDevice reports whether the request comes from a device added by [AddSafeDevice] less than
// [SafeDevicesConfig.Days] ago.
func IsSafeDevice[U auth.Authenticatable](r *web.Request, user *U) (bool, error) {
	row, err := rowOf(r, user)
	if err != nil {
		return false, err
	}

	return row.isSafeDevice(r, From(r)), nil
}

// FlushSafeDevices forgets every safe device of user.
func FlushSafeDevices[U auth.Authenticatable](ctx context.Context, user *U) error {
	row, err := rowOf(ctx, user)
	if err != nil || row.ID == 0 {
		return err
	}
	row.SafeDevices = nil

	return store(ctx, row)
}
