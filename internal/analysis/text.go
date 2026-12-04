package analysis

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxText caps strings taken from the wire.
const maxText = 256

// Text makes an on-the-wire string safe to display and store: invalid UTF-8
// and control characters become '.', surrounding space and trailing NULs are
// trimmed, and the result is capped at maxText runes.
func Text(s string) string {
	s = strings.TrimRight(s, "\x00")
	var b strings.Builder
	n := 0
	for len(s) > 0 && n < maxText {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r == utf8.RuneError && size <= 1 || unicode.IsControl(r) {
			r = '.'
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// Printable reports whether b is mostly text (for best-effort fields whose
// encoding is not certain). Empty input is not printable.
func Printable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	bad := 0
	for _, c := range b {
		if c < 0x20 && c != '\t' || c == 0x7f {
			bad++
		}
	}
	return bad*10 < len(b)
}
