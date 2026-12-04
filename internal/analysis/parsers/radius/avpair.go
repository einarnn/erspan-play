package radius

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"

	"erspan-generator/internal/analysis"
)

const vendorCisco = 9

type avpair struct {
	key string
	val []byte
}

// ciscoAVPairs extracts cisco-avpair (vendor 9, type 1) values from a
// Vendor-Specific attribute. Other vendors, including Microsoft (311, whose
// MS-MPPE attributes carry keys), are not read.
func ciscoAVPairs(vsa []byte) []avpair {
	if len(vsa) < 4 || binary.BigEndian.Uint32(vsa) != vendorCisco {
		return nil
	}
	var out []avpair
	for b := vsa[4:]; len(b) >= 2; {
		n := int(b[1])
		if n < 2 || n > len(b) {
			break
		}
		if b[0] == 1 {
			if k, v, ok := bytes.Cut(b[2:n], []byte("=")); ok {
				out = append(out, avpair{strings.ToLower(string(k)), v})
			}
		}
		b = b[n:]
	}
	return out
}

func (p avpair) sensor() bool {
	switch p.key {
	case "cdp-tlv", "lldp-tlv", "dhcp-option", "http-tlv", "device-platform", "device-platform-version", "device-type":
		return true
	}
	return false
}

func (p avpair) secret() bool {
	for _, s := range []string{"password", "secret", "key"} {
		if strings.Contains(p.key, s) {
			return true
		}
	}
	return false
}

// Device-sensor TLVs carry the original CDP/LLDP/DHCP TLV as binary after
// the "=". The framing is decoded leniently: a 2-byte type and a 2-byte
// length (counting the header or not), or the protocol's own native header.
// This follows observed IOS output but has not been checked against every
// platform; values that don't frame cleanly are ignored.
func sensorTLV(raw []byte, native func([]byte) (uint16, []byte, bool)) (uint16, []byte, bool) {
	if len(raw) >= 4 {
		t, l := binary.BigEndian.Uint16(raw), int(binary.BigEndian.Uint16(raw[2:]))
		if l == len(raw) || l == len(raw)-4 {
			return t, raw[4:], true
		}
	}
	if native != nil {
		return native(raw)
	}
	return 0, nil, false
}

func lldpNative(raw []byte) (uint16, []byte, bool) {
	if len(raw) >= 2 {
		if t, l := uint16(raw[0]>>1), int(raw[0]&1)<<8|int(raw[1]); l == len(raw)-2 {
			return t, raw[2:], true
		}
	}
	return 0, nil, false
}

func dhcpNative(raw []byte) (uint16, []byte, bool) {
	if len(raw) >= 2 && int(raw[1]) == len(raw)-2 {
		return uint16(raw[0]), raw[2:], true
	}
	return 0, nil, false
}

const sensorConf = 70 // relayed by the NAS, not seen first-hand

func (p avpair) hints(res *analysis.Result, client analysis.AssetRef) {
	text := func(v []byte) string {
		if analysis.Printable(v) {
			return string(v)
		}
		return ""
	}
	src := "radius.cisco." + p.key
	switch p.key {
	case "device-platform":
		res.Hint(client, "model", string(p.val), src, sensorConf)
	case "device-platform-version":
		res.Hint(client, "software_version", string(p.val), src, sensorConf)
	case "device-type":
		res.Hint(client, "device_type", string(p.val), src, sensorConf)
	case "cdp-tlv":
		if t, v, ok := sensorTLV(p.val, nil); ok {
			switch t {
			case 1:
				res.Hint(client, "hostname", text(v), src, sensorConf)
			case 5:
				res.Hint(client, "software", text(v), src, sensorConf)
			case 6:
				res.Hint(client, "model", text(v), src, sensorConf)
			}
		}
	case "lldp-tlv":
		if t, v, ok := sensorTLV(p.val, lldpNative); ok {
			switch t {
			case 5:
				res.Hint(client, "hostname", text(v), src, sensorConf)
			case 6:
				res.Hint(client, "software", text(v), src, sensorConf)
			}
		}
	case "dhcp-option":
		if t, v, ok := sensorTLV(p.val, dhcpNative); ok {
			switch t {
			case 12:
				res.Hint(client, "hostname", text(v), src, sensorConf)
			case 60:
				res.Hint(client, "software", text(v), src, sensorConf)
			case 55:
				codes := make([]string, len(v))
				for i, c := range v {
					codes[i] = strconv.Itoa(int(c))
				}
				res.Hint(client, "fingerprint", "dhcp55:"+strings.Join(codes, ","), src, sensorConf)
			}
		}
	case "http-tlv":
		if _, v, ok := sensorTLV(p.val, nil); ok {
			res.Hint(client, "software", text(v), src, 40) // User-Agent
		}
	}
}
