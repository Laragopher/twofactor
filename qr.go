package twofactor

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"rsc.io/qr"
)

// QR returns the QR code of the [Authentication.URI] as an SVG document, sized by [Config.QR]. It uses the
// lowest error correction level, like the PHP package. It returns an error when the URI is too long to encode.
func (a *Authentication) QR(ctx context.Context) (string, error) {
	cfg := From(ctx).QR
	code, err := qr.Encode(a.URI(), qr.L)
	if err != nil {
		return "", fmt.Errorf("twofactor: encoding the QR code: %w", err)
	}

	// One square per dark module, drawn in a grid of modules that the group scales to the size of the SVG.
	var path strings.Builder
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+cfg.Margin, y+cfg.Margin)
			}
		}
	}
	size := strconv.Itoa(cfg.Size)
	scale := float64(cfg.Size) / float64(code.Size+2*cfg.Margin)

	return `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="` + size + `" height="` + size +
		`" viewBox="0 0 ` + size + ` ` + size + `">` +
		`<rect width="` + size + `" height="` + size + `" fill="#ffffff"/>` +
		`<g transform="scale(` + strconv.FormatFloat(scale, 'f', -1, 64) + `)">` +
		`<path fill="#000000" fill-rule="evenodd" d="` + path.String() + `"/></g></svg>` + "\n", nil
}
