package dicom

import (
	"bytes"
	"encoding/binary"
	"strings"

	"erspan-generator/internal/analysis"
)

const (
	scanLimit   = 64 << 10 // bytes of a fragment searched for header elements
	maxValueLen = 1024
	maxTries    = 8 // candidate matches per element before giving up
)

type element struct {
	group, elem uint16
	vr          string
}

var (
	elModality     = element{0x0008, 0x0060, "CS"}
	elManufacturer = element{0x0008, 0x0070, "LO"}
	elInstitution  = element{0x0008, 0x0080, "LO"}
	elStation      = element{0x0008, 0x1010, "SH"}
	elModel        = element{0x0008, 0x1090, "LO"}
	elPatientName  = element{0x0010, 0x0010, "PN"}
	elPatientID    = element{0x0010, 0x0020, "LO"}
	elSerial       = element{0x0018, 0x1000, "LO"}
	elSoftware     = element{0x0018, 0x1020, "LO"}
)

// find locates element e in b by its tag (and VR, for explicit VR) and
// returns its value. This is a pattern search rather than a parse: it works
// on fragments that start mid-dataset. Elements appear in tag order, so the
// first plausible match is the top-level one rather than a copy nested in a
// later sequence (e.g. Contributing Equipment).
func find(b []byte, e element, explicit bool) string {
	tag := binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, e.group), e.elem)
	needle := tag
	if explicit {
		needle = append(needle, e.vr...)
	}
	off := 0
	for range maxTries {
		i := bytes.Index(b[off:], needle)
		if i < 0 {
			return ""
		}
		i += off
		off = i + 1
		var n, start int
		if explicit {
			if len(b) < i+8 {
				return ""
			}
			n, start = int(binary.LittleEndian.Uint16(b[i+6:])), i+8
		} else {
			if len(b) < i+8 {
				return ""
			}
			n, start = int(binary.LittleEndian.Uint32(b[i+4:])), i+8
		}
		if n == 0 || n > maxValueLen || start+n > len(b) {
			continue
		}
		if v := b[start : start+n]; text(v) {
			return strings.ReplaceAll(strings.TrimRight(string(v), "\x00 "), `\`, ", ")
		}
	}
	return ""
}

// text accepts DICOM string values: printable ASCII or UTF-8, padded with
// space or NUL.
func text(v []byte) bool {
	v = bytes.TrimRight(v, "\x00 ")
	if len(v) == 0 {
		return false
	}
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// dataset scans a C-STORE data fragment for the equipment module (and,
// with --pii, patient name and ID). ts is the accepted transfer syntax of
// the presentation context ("" if unknown: both encodings are tried).
func (m *msg) dataset(b []byte, ts string) {
	if ts == tsDeflated || ts == tsExplicitBE {
		return
	}
	b = b[:min(len(b), scanLimit)]
	get := func(e element) string {
		var v string
		if ts != tsImplicitLE {
			v = find(b, e, true)
		}
		if v == "" && (ts == tsImplicitLE || ts == "") {
			v = find(b, e, false)
		}
		return analysis.Text(v)
	}
	eq := Equipment{
		Modality: get(elModality), Manufacturer: get(elManufacturer), Model: get(elModel), Serial: get(elSerial),
		Software: get(elSoftware), Station: get(elStation), Institution: get(elInstitution),
	}
	if m.pk.Opts.PII {
		m.d.Patient = strings.TrimSpace(get(elPatientID) + " " + get(elPatientName))
	}
	if eq == (Equipment{}) {
		return
	}
	m.d.Equipment = &eq
	m.info = append(m.info, strings.Join(nonEmpty(eq.Modality, eq.Manufacturer, eq.Model), " "))
	if m.p.forwarder(m.me, eq) {
		// The sender stores images from several devices: it is a PACS or
		// router, and the equipment module describes someone else.
		m.res.Hint(m.me, "role", "dicom-forwarder", "dicom.dataset", 70)
		return
	}
	const conf = 40 // the acquiring device, which is usually but not always the sender
	m.res.Hint(m.me, "device_type", eq.Modality, "dicom.dataset.modality", conf)
	m.res.Hint(m.me, "vendor", eq.Manufacturer, "dicom.dataset.manufacturer", conf)
	m.res.Hint(m.me, "model", eq.Model, "dicom.dataset.model", conf)
	m.res.Hint(m.me, "serial", eq.Serial, "dicom.dataset.serial", conf)
	m.res.Hint(m.me, "software_version", eq.Software, "dicom.dataset.software-versions", conf)
	m.res.Hint(m.me, "device_name", eq.Station, "dicom.dataset.station-name", conf)
}

// forwarder records the equipment a sender has stored and reports whether
// it has stored from more than one device.
func (p *Parser) forwarder(sender analysis.AssetRef, eq Equipment) bool {
	if eq.Manufacturer == "" && eq.Model == "" && eq.Serial == "" {
		return false
	}
	key := sender.MAC + "|" + sender.IP
	tuple := eq.Manufacturer + "|" + eq.Model + "|" + eq.Serial
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := p.senders[key]
	if seen == nil {
		if len(p.senders) >= maxSenders {
			clear(p.senders)
		}
		seen = map[string]bool{}
		p.senders[key] = seen
	}
	if len(seen) < maxEquip {
		seen[tuple] = true
	}
	return len(seen) > 1
}

func nonEmpty(s ...string) []string {
	var out []string
	for _, v := range s {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
