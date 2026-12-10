// Package twofactor adds two-factor authentication (TOTP, RFC 6238) to a go.laravel.com application: a secret
// and a QR code to enroll an authenticator app, codes and recovery codes, safe devices that skip the code, a
// two-step login, middleware to require or confirm the code on routes, and a validation rule. List [New] in
// laravel.Options.Packages, then call the functions with a context that carries the application.
package twofactor

import (
	"context"
	"embed"
	"io/fs"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/schema"
)

//go:embed views
var viewFiles embed.FS

// Package installs the two-factor settings, the migration and the views in an application. List it in
// laravel.Options.Packages.
type Package struct {
	configure []func(*Config)
}

// New returns the package. Each configure function changes the package defaults, after the environment is read.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// settings is the services value of the package: the resolved [Config].
type settings struct{ cfg Config }

// Register resolves the [Config]: the defaults, then TWOFACTOR_ISSUER, then the configure functions, then the
// validation. It stores the result as the application's services, and returns an error that stops the
// application from starting when a setting is wrong or the table name changed after the model read it.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := defaults()
	cfg.Issuer = app.Env().String("TWOFACTOR_ISSUER", cfg.Issuer)
	for _, configure := range p.configure {
		configure(&cfg)
	}
	if cfg.Issuer == "" {
		cfg.Issuer = app.Config().App.Name
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if err := table.Set(cfg.Table); err != nil {
		return err
	}
	files, err := fs.Sub(viewFiles, "views")
	if err != nil {
		return err
	}

	app.Services(&settings{cfg: cfg})
	app.Views("twofactor", files)
	app.Migrations(createTable(cfg))

	return nil
}

// From returns a copy of the resolved [Config] of the application that ctx carries. It panics when the package
// is not installed, like [laravel.ServicesOf].
func From(ctx context.Context) Config {
	return laravel.ServicesOf[*settings](ctx).cfg
}

// createTable is the migration of the table. It reads the name when it runs, after [Package.Register] set it.
func createTable(cfg Config) db.Migration {
	return db.Migration{
		Name: "2026_12_10_000000_create_two_factor_authentications_table",
		Run: func(ctx context.Context) error {
			return schema.Create(ctx, table.Name(), func(t *schema.Blueprint) {
				t.ID()
				cfg.Morph.Columns(t, "authenticatable", "two_factor_authenticatable_index")
				t.Text("shared_secret")
				t.Timestamp("enabled_at").Nullable()
				t.String("label")
				t.TinyInteger("digits").Unsigned().Default(cfg.TOTP.Digits)
				t.TinyInteger("seconds").Unsigned().Default(cfg.TOTP.Seconds)
				t.TinyInteger("window").Unsigned().Default(cfg.TOTP.Window)
				t.String("algorithm").Length(16).Default(cfg.TOTP.Algorithm)
				t.Text("recovery_codes").Nullable()
				t.Timestamp("recovery_codes_generated_at").Nullable()
				t.JSON("safe_devices").Nullable()
				t.Timestamps()
				t.Unique("authenticatable_type", "authenticatable_id").Name("two_factor_authenticatable_unique")
			})
		},
	}
}
