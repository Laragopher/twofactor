package twofactor

import "context"

// UseRecoveryCode exposes useRecoveryCode, to call it with a row that is out of date.
func UseRecoveryCode(ctx context.Context, row *Authentication, given string) (used, depleted bool, err error) {
	return useRecoveryCode(ctx, row, given)
}
