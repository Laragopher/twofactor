package twofactor

import (
	"errors"
	"fmt"
)

var (
	// ErrEmptyIssuer matches the error returned when the issuer of a TOTP label is empty. Use [errors.Is].
	ErrEmptyIssuer = errors.New("twofactor: the issuer is empty")

	// ErrEmptyIdentifier matches the error returned when the user identifier of a TOTP label is empty. Use [errors.Is].
	ErrEmptyIdentifier = errors.New("twofactor: the user identifier is empty")

	// ErrLoginExpired matches the error returned by [Complete] when no login is waiting for a code, because
	// it was never started, it was already completed, or its time ran out. Use [errors.Is].
	ErrLoginExpired = errors.New("twofactor: the login expired or was never started")

	// ErrInvalidConfig matches the error returned by startup when a [Config] setting is wrong. Use [errors.Is];
	// the error itself is a [*ConfigError].
	ErrInvalidConfig = errors.New("twofactor: invalid config")
)

// ConfigError reports the setting of the [Config] that stopped the application from starting.
type ConfigError struct {
	// Setting is the name of the setting, like "TOTP.Digits".
	Setting string
	// Problem says what is wrong with it.
	Problem string
}

// Error returns the message with the setting and its problem.
func (e *ConfigError) Error() string {
	return fmt.Sprintf("twofactor: Config.%s %s", e.Setting, e.Problem)
}

// Is reports whether target is [ErrInvalidConfig].
func (e *ConfigError) Is(target error) bool { return target == ErrInvalidConfig }
