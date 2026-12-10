package twofactor

import (
	"context"
	"crypto/subtle"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/str"
)

// newRecoveryCodes returns a fresh set, made by [RecoveryConfig.Generator] or, without one, by random
// uppercase letters and digits.
func newRecoveryCodes(cfg RecoveryConfig) []RecoveryCode {
	generate := cfg.Generator
	if generate == nil {
		generate = func(length, _, _ int) string { return strings.ToUpper(str.Random(length)) }
	}

	codes := make([]RecoveryCode, cfg.Codes)
	for i := range codes {
		codes[i].Code = generate(cfg.Length, i+1, cfg.Codes)
	}

	return codes
}

// unused counts the codes that were not used.
func unused(codes []RecoveryCode) int {
	count := 0
	for _, code := range codes {
		if code.UsedAt == nil {
			count++
		}
	}

	return count
}

// find returns the index of the unused code equal to the given one, ignoring case, or -1. It compares every
// code in constant time, so the time does not tell how close a guess was.
func find(codes []RecoveryCode, given string) int {
	given = strings.ToUpper(given)
	found := -1
	for i, code := range codes {
		equal := subtle.ConstantTimeCompare([]byte(strings.ToUpper(code.Code)), []byte(given)) == 1
		if equal && code.UsedAt == nil && found < 0 {
			found = i
		}
	}

	return found
}

// useRecoveryCode marks the unused recovery code equal to given as used, and reports whether it did and
// whether none is left. Two requests that race for the same code cannot both win: the row is locked and
// read again inside a transaction. The row is updated with the saved state.
func useRecoveryCode(ctx context.Context, row *Authentication, given string) (used, depleted bool, err error) {
	err = db.Transaction(ctx, func(ctx context.Context) error {
		fresh, err := model.Query[Authentication]().WhereEq("id", row.ID).LockForUpdate().First(ctx)
		if err != nil || fresh.RecoveryCodes == nil {
			return err
		}
		codes := fresh.RecoveryCodes.Value
		index := find(codes, given)
		if index < 0 {
			return nil
		}

		now := date.Now(ctx)
		codes[index].UsedAt = &now
		used, depleted = true, unused(codes) == 0
		*row = fresh

		return model.Save(ctx, row)
	})

	return used && err == nil, depleted && err == nil, err
}

// setRecoveryCodes replaces the codes of the row with a new set made now.
func (a *Authentication) setRecoveryCodes(cfg Config, now time.Time) {
	a.RecoveryCodes = &crypt.Encrypted[[]RecoveryCode]{Value: newRecoveryCodes(cfg.Recovery)}
	a.RecoveryCodesGeneratedAt = &now
}
