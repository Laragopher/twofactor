package twofactor

import (
	"context"
	"fmt"
	"reflect"
	"strconv"

	"go.laravel.com/auth"
	"go.laravel.com/validation"
)

// TotpRule is the [validation.Rule] returned by [Totp]. A blank field is skipped, so require the field in your form.
type TotpRule[U auth.Authenticatable] struct {
	recovery bool
	message  string
}

// Totp fails a field that is not a valid TOTP code of the authenticated user of type U, or one of its unused
// recovery codes, which it then uses. A guest, and a user with two-factor authentication off, fail. A number
// is accepted too, like a JSON integer, and gets its leading zeros back.
func Totp[U auth.Authenticatable]() TotpRule[U] {
	return TotpRule[U]{recovery: true, message: "The :attribute field is invalid or has expired."}
}

// ExcludeRecovery returns a copy of the rule that accepts only TOTP codes.
func (r TotpRule[U]) ExcludeRecovery() TotpRule[U] {
	r.recovery = false

	return r
}

// Message returns a copy of the rule failing with text, which may use :attribute.
func (r TotpRule[U]) Message(text string) TotpRule[U] {
	r.message = text

	return r
}

// Validate implements [validation.Rule].
func (r TotpRule[U]) Validate(ctx context.Context, f validation.Field) error {
	fail := &validation.Failure{Rule: "totp", Message: r.message}
	// A context with no authentication at all, like a job, is a guest, and auth.User would panic.
	if auth.ID(ctx) == "" {
		return fail
	}
	user := auth.User[U](ctx)
	row, err := rowOf(ctx, user)
	if err != nil {
		return err
	}

	code, ok := codeOf(fieldValue(f), row.Digits)
	if !ok {
		return fail
	}
	valid, err := validate(ctx, user, row, code, r.recovery)
	if err != nil || !valid {
		return orFail(err, fail)
	}

	return nil
}

// orFail returns err, or the failure when there is none.
func orFail(err error, fail *validation.Failure) error {
	if err != nil {
		return err
	}

	return fail
}

// fieldValue returns the typed value bound to the field, or the raw input.
func fieldValue(f validation.Field) any {
	if bound, ok := f.Bound(); ok {
		return bound
	}

	return f.Value
}

// codeOf returns the text of a string or integer value, with zeros added to the left up to digits for a number.
func codeOf(value any, digits int) (string, bool) {
	switch v := reflect.ValueOf(value); v.Kind() {
	case reflect.String:
		return v.String(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return fmt.Sprintf("%0*d", digits, v.Int()), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return fmt.Sprintf("%0*d", digits, v.Uint()), true
	case reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'f', 0, 64), true
	}

	return "", false
}
