package twofactor

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"time"

	"github.com/laragopher/metamodel"
	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// table is the name of the table, shared by the model and the migration. The model schema reads it once
// per process, so [metamodel.Table] refuses a name that changes after that.
var table = metamodel.NewTable("two_factor_authentications")

// Authentication is the two-factor row of one user: the shared secret and the TOTP setup, the recovery codes
// and the safe devices. A user has one row, found by the morph name and the identifier of the user. A user
// without a row has an unsaved one, which is disabled. Read and change it with the functions of the package.
type Authentication struct {
	ID                       int64                            `json:"id"`
	AuthenticatableType      string                           `json:"authenticatable_type"`
	AuthenticatableID        string                           `json:"authenticatable_id"`
	SharedSecret             crypt.Encrypted[string]          `json:"-"`
	EnabledAt                *time.Time                       `json:"enabled_at"`
	Label                    string                           `json:"label"`
	Digits                   int                              `json:"digits"`
	Seconds                  int                              `json:"seconds"`
	Window                   int                              `json:"window"`
	Algorithm                string                           `json:"algorithm"`
	RecoveryCodes            *crypt.Encrypted[[]RecoveryCode] `json:"-"`
	RecoveryCodesGeneratedAt *time.Time                       `json:"recovery_codes_generated_at"`
	SafeDevices              *db.JSON[[]SafeDevice]           `json:"-"`
	CreatedAt                time.Time                        `json:"created_at"`
	UpdatedAt                time.Time                        `json:"updated_at"`
}

// TableName returns the name set by [Config.Table], which the model reads once per process.
func (Authentication) TableName() string { return table.Name() }

// RecoveryCode is one recovery code and the moment it was used, or nil.
type RecoveryCode struct {
	Code   string     `json:"code"`
	UsedAt *time.Time `json:"used_at"`
}

// SafeDevice is a device that skips the code. Remember is the SHA-256 of its token, so a leaked row
// does not hold a valid token.
type SafeDevice struct {
	Remember string `json:"2fa_remember"`
	IP       string `json:"ip"`
	AddedAt  int64  `json:"added_at"`
}

// Enabled reports whether the user confirmed a code and so has two-factor authentication on.
func (a *Authentication) Enabled() bool { return a.EnabledAt != nil }

// rowOf returns the row of user, or an unsaved disabled one with the TOTP setup of the [Config].
func rowOf[U auth.Authenticatable](ctx context.Context, user *U) (*Authentication, error) {
	kind, id := model.MorphName[U](), (*user).AuthIdentifier()
	row, err := model.Query[Authentication]().WhereEq("authenticatable_type", kind).WhereEq("authenticatable_id", id).First(ctx)
	found, err := auth.Found(&row, err)
	if err != nil || found != nil {
		return found, err
	}

	cfg := From(ctx)

	return &Authentication{
		AuthenticatableType: kind,
		AuthenticatableID:   id,
		Digits:              cfg.TOTP.Digits,
		Seconds:             cfg.TOTP.Seconds,
		Window:              cfg.TOTP.Window,
		Algorithm:           cfg.TOTP.Algorithm,
	}, nil
}

// store inserts the row, or updates it when it was saved before.
func store(ctx context.Context, row *Authentication) error {
	if row.ID == 0 {
		return model.Create(ctx, row)
	}

	return model.Save(ctx, row)
}

// flush clears the state of the row, applies the TOTP setup of the [Config] and gives it a new random secret.
// It keeps the label.
func (a *Authentication) flush(cfg Config) error {
	secret := make([]byte, cfg.SecretLength)
	if _, err := rand.Read(secret); err != nil {
		return errors.Join(errors.New("twofactor: reading random bytes"), err)
	}

	a.SharedSecret = crypt.NewEncrypted(base32.StdEncoding.EncodeToString(secret))
	a.EnabledAt, a.RecoveryCodes, a.RecoveryCodesGeneratedAt, a.SafeDevices = nil, nil, nil, nil
	a.Digits, a.Seconds, a.Window, a.Algorithm = cfg.TOTP.Digits, cfg.TOTP.Seconds, cfg.TOTP.Window, cfg.TOTP.Algorithm

	return nil
}
