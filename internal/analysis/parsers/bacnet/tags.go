package bacnet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf16"

	"erspan-generator/internal/analysis"
)

var errShort = errors.New("bacnet: truncated tag")

// tag is one ASN.1-style BACnet tag (ASHRAE 135 clause 20.2).
type tag struct {
	num         int
	ctx         bool
	open, close bool
	lvt         int    // length/value/type: the value itself for application booleans
	data        []byte // content octets
}

// Application tag numbers.
const (
	appNull = iota
	appBool
	appUnsigned
	appSigned
	appReal
	appDouble
	appOctets
	appChars
	appBits
	appEnum
	appDate
	appTime
	appObjectID
)

func readTag(b []byte) (tag, []byte, error) {
	if len(b) < 1 {
		return tag{}, nil, errShort
	}
	t := tag{num: int(b[0] >> 4), ctx: b[0]&0x08 != 0, lvt: int(b[0] & 0x07)}
	b = b[1:]
	if t.num == 15 {
		if len(b) < 1 {
			return tag{}, nil, errShort
		}
		t.num, b = int(b[0]), b[1:]
	}
	if t.ctx && t.lvt == 6 {
		t.open = true
		return t, b, nil
	}
	if t.ctx && t.lvt == 7 {
		t.close = true
		return t, b, nil
	}
	if !t.ctx && t.num == appBool {
		return t, b, nil // value is in lvt, no content
	}
	n := t.lvt
	if n == 5 {
		if len(b) < 1 {
			return tag{}, nil, errShort
		}
		n, b = int(b[0]), b[1:]
		switch n {
		case 254:
			if len(b) < 2 {
				return tag{}, nil, errShort
			}
			n, b = int(binary.BigEndian.Uint16(b)), b[2:]
		case 255:
			if len(b) < 4 {
				return tag{}, nil, errShort
			}
			n, b = int(binary.BigEndian.Uint32(b)), b[4:]
		}
	}
	if n > len(b) {
		return tag{}, nil, errShort
	}
	t.data, b = b[:n], b[n:]
	return t, b, nil
}

func (t tag) is(num int, ctx bool) bool { return t.num == num && t.ctx == ctx && !t.open && !t.close }

func (t tag) uint() uint64 {
	var v uint64
	for _, c := range t.data[:min(len(t.data), 8)] {
		v = v<<8 | uint64(c)
	}
	return v
}

// objectID decodes a 4-octet object identifier: 10-bit type, 22-bit instance.
func objectID(d []byte) (typ int, inst uint32, ok bool) {
	if len(d) != 4 {
		return 0, 0, false
	}
	v := binary.BigEndian.Uint32(d)
	return int(v >> 22), v & 0x3fffff, true
}

// expect reads a primitive tag with the given number and class.
func expect(b []byte, num int, ctx bool) (tag, []byte, error) {
	t, rest, err := readTag(b)
	if err != nil {
		return t, nil, err
	}
	if !t.is(num, ctx) {
		return t, nil, fmt.Errorf("bacnet: expected %s tag %d", class(ctx), num)
	}
	return t, rest, nil
}

func class(ctx bool) string {
	if ctx {
		return "context"
	}
	return "application"
}

// values reads tags up to the closing tag matching an opening context tag
// already consumed, returning the application-tagged values at the top
// level rendered as text (constructed values are skipped).
func values(b []byte, num int) ([]string, []byte, error) {
	var out []string
	depth := 0
	for {
		t, rest, err := readTag(b)
		if err != nil {
			return out, nil, err
		}
		b = rest
		switch {
		case t.open:
			depth++
		case t.close && depth == 0:
			if t.num != num {
				return out, nil, errors.New("bacnet: mismatched closing tag")
			}
			return out, b, nil
		case t.close:
			depth--
		case depth == 0 && !t.ctx:
			out = append(out, appValue(t))
		}
	}
}

// skip consumes tags up to the closing tag matching an opening tag already read.
func skip(b []byte, num int) ([]byte, error) {
	_, rest, err := values(b, num)
	return rest, err
}

func appValue(t tag) string {
	d := t.data
	switch t.num {
	case appNull:
		return "null"
	case appBool:
		return fmt.Sprint(t.lvt != 0)
	case appUnsigned, appEnum:
		return fmt.Sprint(t.uint())
	case appSigned:
		if len(d) == 0 || len(d) > 8 {
			return "?"
		}
		v := int64(int8(d[0]))
		for _, c := range d[1:] {
			v = v<<8 | int64(c)
		}
		return fmt.Sprint(v)
	case appReal:
		if len(d) == 4 {
			return fmt.Sprint(math.Float32frombits(binary.BigEndian.Uint32(d)))
		}
	case appDouble:
		if len(d) == 8 {
			return fmt.Sprint(math.Float64frombits(binary.BigEndian.Uint64(d)))
		}
	case appOctets, appBits:
		return fmt.Sprintf("%x", d)
	case appChars:
		return charString(d)
	case appDate:
		if len(d) == 4 {
			return fmt.Sprintf("%04d-%02d-%02d", 1900+int(d[0]), d[1], d[2])
		}
	case appTime:
		if len(d) == 4 {
			return fmt.Sprintf("%02d:%02d:%02d", d[0], d[1], d[2])
		}
	case appObjectID:
		if typ, inst, ok := objectID(d); ok {
			return objectName(typ, inst)
		}
	}
	return "?"
}

// charString decodes the character sets seen in practice: UTF-8 (0),
// UCS-2 (4) and ISO 8859-1 (5).
func charString(d []byte) string {
	if len(d) == 0 {
		return ""
	}
	set, s := d[0], d[1:]
	switch set {
	case 0:
		return analysis.Text(string(s))
	case 4:
		u := make([]uint16, len(s)/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(s[2*i:])
		}
		return analysis.Text(string(utf16.Decode(u)))
	case 5:
		var b strings.Builder
		for _, c := range s {
			b.WriteRune(rune(c))
		}
		return analysis.Text(b.String())
	}
	return fmt.Sprintf("(charset %d)", set)
}
