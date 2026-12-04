package tls

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"

	"erspan-generator/internal/analysis"
)

const (
	extSNI               = 0x0000
	extSupportedGroups   = 0x000a
	extSigAlgs           = 0x000d
	extALPN              = 0x0010
	extSupportedVersions = 0x002b
	extPSKModes          = 0x002d
	extSigAlgsCert       = 0x0032
)

// fixedExts are the extensions whose length and data are part of the NPF
// tls/1 fingerprint; for all others only the type is. This is mercury's
// static_extension_types minus the QUIC transport parameters (0x0039,
// 0xffa5), which mercury encodes as a sorted ID list and which do not occur
// in TLS over TCP.
var fixedExts = map[uint16]bool{
	0x0001: true, 0x0005: true, 0x0007: true, 0x0008: true, 0x0009: true, 0x000a: true, 0x000b: true,
	0x000d: true, 0x000f: true, 0x0010: true, 0x0011: true, 0x0018: true, 0x001b: true, 0x001c: true,
	0x002b: true, 0x002d: true, 0x0032: true, 0x5500: true,
}

// helloRetryRandom is the ServerHello.random of a TLS 1.3 HelloRetryRequest.
var helloRetryRandom, _ = hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

func isGrease16(x uint16) bool { return x&0x0f == 0x0a && x>>8 == x&0xff }

func degrease16(x uint16) uint16 {
	if isGrease16(x) {
		return 0x0a0a
	}
	return x
}

func degrease8(x byte) byte {
	if x%31 == 11 {
		return 0x0b
	}
	return x
}

// ClientHello is the decoded identity-relevant content of a ClientHello.
type ClientHello struct {
	Version           string   `json:"version"` // legacy_version
	SNI               string   `json:"sni,omitempty"`
	ALPN              []string `json:"alpn,omitempty"`
	SupportedVersions []string `json:"supported_versions,omitempty"`
	CipherSuites      int      `json:"cipher_suites"`
	Fingerprint       string   `json:"fingerprint,omitempty"` // NPF tls/1, complete messages only

	version uint16
	ciphers []byte // cipher_suites vector without its length
	exts    []byte // extensions block (may be cut short)
}

// parseClientHello decodes a ClientHello body. With complete false (the
// message was cut short) it decodes what is there and computes no
// fingerprint.
func parseClientHello(b []byte, complete bool) (*ClientHello, bool) {
	if len(b) < 2+32+1 {
		return nil, false
	}
	h := &ClientHello{version: binary.BigEndian.Uint16(b)}
	h.Version = versionName(h.version)
	b = b[34:]
	b = skip8(b) // session ID
	if len(b) < 2 {
		return h, !complete
	}
	n := int(binary.BigEndian.Uint16(b))
	if n%2 != 0 || (complete && n > len(b)-2) {
		return nil, false
	}
	h.ciphers = b[2:min(2+n, len(b))]
	h.CipherSuites = len(h.ciphers) / 2
	if b = b[min(2+n, len(b)):]; len(b) >= 1 {
		b = skip8(b) // compression methods
		if len(b) >= 2 {
			n := int(binary.BigEndian.Uint16(b))
			h.exts = b[2:min(2+n, len(b))]
		}
	}
	walkExtensions(h.exts, func(typ uint16, v []byte) {
		switch typ {
		case extSNI: // server_name_list: (type 0, host_name)
			if len(v) >= 5 && v[2] == 0 {
				if l := int(binary.BigEndian.Uint16(v[3:])); l <= len(v)-5 {
					h.SNI = analysis.Text(string(v[5 : 5+l]))
				}
			}
		case extALPN:
			if len(v) >= 2 {
				h.ALPN = alpnNames(v[2:])
			}
		case extSupportedVersions:
			if len(v) >= 1 {
				for l := v[1:min(1+int(v[0]), len(v))]; len(l) >= 2; l = l[2:] {
					if x := binary.BigEndian.Uint16(l); !isGrease16(x) {
						h.SupportedVersions = append(h.SupportedVersions, versionName(x))
					}
				}
			}
		}
	})
	if complete {
		h.Fingerprint = fingerprint(h)
	}
	return h, true
}

func skip8(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return b[min(1+int(b[0]), len(b)):]
}

// walkExtensions calls fn for each complete extension. As in NPF, an
// incomplete header or over-long value ends the walk.
func walkExtensions(b []byte, fn func(typ uint16, v []byte)) {
	for len(b) >= 4 {
		l := int(binary.BigEndian.Uint16(b[2:]))
		if l > len(b)-4 {
			return
		}
		fn(binary.BigEndian.Uint16(b), b[4:4+l])
		b = b[4+l:]
	}
}

func alpnNames(b []byte) []string {
	var out []string
	for len(b) > 0 && int(b[0]) < len(b) && len(out) < 8 {
		if n := string(b[1 : 1+b[0]]); len(n) == 2 && isGrease16(binary.BigEndian.Uint16(b[1:])) {
			out = append(out, "GREASE")
		} else {
			out = append(out, analysis.Text(n))
		}
		b = b[1+b[0]:]
	}
	return out
}

// fingerprint computes the NPF tls/1 string of a complete ClientHello, as
// mercury does (github.com/cisco/mercury, src/libmerc/tls.h): note that the
// version is ClientHello.legacy_version, not the record-layer version that
// doc/npf.md names.
func fingerprint(h *ClientHello) string {
	var b strings.Builder
	b.WriteString("tls/1/(")
	b.WriteString(hex.EncodeToString(binary.BigEndian.AppendUint16(nil, h.version)))
	b.WriteString(")(")
	b.WriteString(hex16s(h.ciphers, degrease16))
	b.WriteString(")[")
	var exts []string
	walkExtensions(h.exts, func(typ uint16, v []byte) { exts = append(exts, npfExtension(typ, v)) })
	slices.Sort(exts)
	b.WriteString(strings.Join(exts, ""))
	b.WriteString("]")
	return b.String()
}

func npfExtension(typ uint16, v []byte) string {
	t := degrease16(typ)
	if !fixedExts[t] {
		return "(" + hex.EncodeToString(binary.BigEndian.AppendUint16(nil, t)) + ")"
	}
	var data string
	switch typ {
	case extSupportedGroups, extSigAlgs, extSigAlgsCert:
		data = npfVector(v, 2, 2)
	case extSupportedVersions:
		data = npfVector(v, 1, 2)
	case extPSKModes:
		data = npfVector(v, 1, 1)
	case extALPN:
		data = npfALPN(v)
	default:
		data = hex.EncodeToString(v)
	}
	return "(" + hex.EncodeToString(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, t), uint16(len(v)))) + data + ")"
}

// npfVector normalises a length-prefixed vector of GREASE-able elements. A
// malformed vector (length not a multiple of the element size, or longer
// than the data) is copied raw; bytes after a valid vector are copied raw.
func npfVector(v []byte, lenSize, elemSize int) string {
	if len(v) < lenSize {
		return hex.EncodeToString(v)
	}
	n := int(v[0])
	if lenSize == 2 {
		n = int(binary.BigEndian.Uint16(v))
	}
	if n%elemSize != 0 || n > len(v)-lenSize {
		return hex.EncodeToString(v)
	}
	var norm string
	if elemSize == 1 {
		e := bytes.Clone(v[lenSize : lenSize+n])
		for i := range e {
			e[i] = degrease8(e[i])
		}
		norm = hex.EncodeToString(e)
	} else {
		norm = hex16s(v[lenSize:lenSize+n], degrease16)
	}
	return hex.EncodeToString(v[:lenSize]) + norm + hex.EncodeToString(v[lenSize+n:])
}

// npfALPN keeps the list and name lengths and replaces 2-byte GREASE names
// with 0a0a. A malformed name (zero or over-long length) and everything after
// it in the list is copied raw.
func npfALPN(v []byte) string {
	if len(v) < 2 {
		return hex.EncodeToString(v)
	}
	n := int(binary.BigEndian.Uint16(v))
	if n > len(v)-2 {
		return hex.EncodeToString(v)
	}
	var b strings.Builder
	b.WriteString(hex.EncodeToString(v[:2]))
	for names := v[2 : 2+n]; len(names) > 0; {
		l := int(names[0])
		if l == 0 || l > len(names)-1 {
			b.WriteString(hex.EncodeToString(names))
			break
		}
		b.WriteString(hex.EncodeToString(names[:1]))
		if l == 2 && isGrease16(binary.BigEndian.Uint16(names[1:])) {
			b.WriteString("0a0a")
		} else {
			b.WriteString(hex.EncodeToString(names[1 : 1+l]))
		}
		names = names[1+l:]
	}
	b.WriteString(hex.EncodeToString(v[2+n:]))
	return b.String()
}

func hex16s(b []byte, f func(uint16) uint16) string {
	out := make([]byte, 0, len(b))
	for ; len(b) >= 2; b = b[2:] {
		out = binary.BigEndian.AppendUint16(out, f(binary.BigEndian.Uint16(b)))
	}
	return hex.EncodeToString(out)
}

// ServerHello is the decoded content of a ServerHello.
type ServerHello struct {
	Version     string `json:"version"` // negotiated (supported_versions if present)
	CipherSuite string `json:"cipher_suite"`
	ALPN        string `json:"alpn,omitempty"`
	HelloRetry  bool   `json:"hello_retry_request,omitempty"`
}

func parseServerHello(b []byte) (*ServerHello, bool) {
	if len(b) < 2+32+1 {
		return nil, false
	}
	ver := binary.BigEndian.Uint16(b)
	s := &ServerHello{HelloRetry: bytes.Equal(b[2:34], helloRetryRandom)}
	b = skip8(b[34:])
	if len(b) < 3 {
		return nil, false
	}
	s.CipherSuite = cipherName(binary.BigEndian.Uint16(b))
	if b = b[3:]; len(b) >= 2 {
		n := int(binary.BigEndian.Uint16(b))
		walkExtensions(b[2:min(2+n, len(b))], func(typ uint16, v []byte) {
			switch {
			case typ == extSupportedVersions && len(v) == 2:
				ver = binary.BigEndian.Uint16(v)
			case typ == extALPN && len(v) >= 3:
				if names := alpnNames(v[2:]); len(names) == 1 {
					s.ALPN = names[0]
				}
			}
		})
	}
	s.Version = versionName(ver)
	return s, true
}
