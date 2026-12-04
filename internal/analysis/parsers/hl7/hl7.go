// Package hl7 decodes HL7 v2 messages (MLLP-framed or bare) per TCP
// segment. Identity comes from the MSH sending/receiving application, SFT
// (software) and equipment identifiers (EQU-1, OBX-18). Patient segments are
// only looked at with --pii, and clinical values never.
package hl7

import (
	"errors"
	"fmt"
	"strings"

	"erspan-generator/internal/analysis"
)

type Parser struct{}

func New() *Parser { return &Parser{} }

func (*Parser) Name() string                     { return "hl7" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportTCP} }
func (*Parser) DefaultPorts() []uint16           { return []uint16{2575} }

const (
	sob         = 0x0b // MLLP start of block
	eob         = 0x1c // MLLP end of block
	maxSegments = 64
	maxEquip    = 16
)

// headerAt reports whether b starts with a header segment (MSH, or a
// batch/file header) followed by a plausible field separator.
func headerAt(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	switch string(b[:3]) {
	case "MSH", "BHS", "FHS":
	default:
		return false
	}
	sep := b[3]
	return sep > 0x20 && sep < 0x7f && !isAlnum(sep) && b[4] != sep // encoding characters follow
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	b := pk.Payload
	switch {
	case len(b) > 0 && b[0] == sob && headerAt(b[1:]):
		return 95
	case headerAt(b):
		return 70
	}
	return 0
}

// Detail is the per-packet HL7 summary.
type Detail struct {
	Framing           string   `json:"framing"` // mllp, bare, continuation
	MessageType       string   `json:"message_type,omitempty"`
	ControlID         string   `json:"control_id,omitempty"`
	ProcessingID      string   `json:"processing_id,omitempty"`
	Version           string   `json:"version,omitempty"`
	Charset           string   `json:"charset,omitempty"`
	SendingApp        string   `json:"sending_app,omitempty"`
	SendingFacility   string   `json:"sending_facility,omitempty"`
	ReceivingApp      string   `json:"receiving_app,omitempty"`
	ReceivingFacility string   `json:"receiving_facility,omitempty"`
	AckCode           string   `json:"ack_code,omitempty"`       // MSA-1
	AckControlID      string   `json:"ack_control_id,omitempty"` // MSA-2
	Software          []string `json:"software,omitempty"`       // SFT: vendor / product / version / binary ID
	Equipment         []string `json:"equipment,omitempty"`      // EQU-1, OBX-18
	Patient           string   `json:"patient,omitempty"`        // PID-3 / PID-5, only with --pii
	Segments          []string `json:"segments,omitempty"`       // segment IDs in order
	Complete          bool     `json:"complete"`                 // end of block seen in this TCP segment
	MoreMessages      int      `json:"more_messages,omitempty"`  // further messages in the segment, not decoded
}

// enc holds the delimiters declared in MSH-1/MSH-2.
type enc struct {
	field, comp, rep, esc, sub byte
	latin1                     bool // MSH-18 8859/1
}

var defaultEnc = enc{'|', '^', '~', '\\', '&', false}

// flowState keeps the delimiters so continuation segments can be read.
type flowState struct {
	enc  enc
	open bool // a message is in progress
}

func (*Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	b := pk.Payload
	d := &Detail{}
	res := &analysis.Result{Detail: d}
	var st *flowState
	if pk.Flow != nil {
		st = pk.Flow.State("hl7", func() any { return &flowState{enc: defaultEnc} }).(*flowState)
	}
	switch {
	case len(b) > 0 && b[0] == sob && headerAt(b[1:]):
		d.Framing, res.Confidence, b = "mllp", 95, b[1:]
	case headerAt(b):
		d.Framing, res.Confidence = "bare", 80
	case st != nil && st.open:
		// Mid-message: skip the partial first line, read whole ones.
		i := strings.IndexAny(string(b), "\r\n")
		if i < 0 {
			return nil, errors.New("hl7: continuation without a segment boundary")
		}
		d.Framing, res.Confidence, b = "continuation", 60, b[i+1:]
	default:
		return nil, errors.New("hl7: no message header")
	}

	if end := indexByte(b, eob); end >= 0 {
		d.Complete = true
		d.MoreMessages = strings.Count(string(b[end:]), string([]byte{sob}))
		b = b[:end]
	}
	e := defaultEnc
	if st != nil && d.Framing == "continuation" {
		e = st.enc
	}

	me, peer := pk.Sender(), pk.Receiver()
	equip := map[string]bool{}
	lines := strings.FieldsFunc(string(b), func(r rune) bool { return r == '\r' || r == '\n' })
	if !d.Complete && d.Framing != "bare" && len(lines) > 1 && !strings.HasSuffix(string(b), "\r") {
		lines = lines[:len(lines)-1] // cut off mid-line by the TCP segment boundary
	}
	for _, line := range lines {
		if len(line) < 3 {
			continue
		}
		id := line[:3]
		if !segmentID(id) {
			continue // a partial line from a cut-off segment
		}
		if len(d.Segments) < maxSegments {
			d.Segments = append(d.Segments, id)
		}
		if id == "MSH" {
			if len(line) < 8 {
				continue
			}
			e = enc{field: line[3], comp: line[4], rep: line[5], esc: line[6], sub: line[7]}
		}
		f := e.fields(line)
		switch id {
		case "MSH":
			d.Charset = e.text(get(f, 18))
			e.latin1 = strings.Contains(d.Charset, "8859/1")
			d.SendingApp, d.SendingFacility = e.hd(f, 3), e.hd(f, 4)
			d.ReceivingApp, d.ReceivingFacility = e.hd(f, 5), e.hd(f, 6)
			d.MessageType = e.comps(get(f, 9), 2)
			d.ControlID, d.ProcessingID, d.Version = e.text(get(f, 10)), e.first(get(f, 11)), e.first(get(f, 12))
			res.Hint(me, "software", e.first(get(f, 3)), "hl7.msh-3", 70)
			res.Hint(me, "device_name", e.first(get(f, 4)), "hl7.msh-4", 50)
			res.Hint(peer, "software", e.first(get(f, 5)), "hl7.msh-5", 50)
			res.Hint(peer, "device_name", e.first(get(f, 6)), "hl7.msh-6", 40)
		case "MSA":
			d.AckCode, d.AckControlID = e.first(get(f, 1)), e.text(get(f, 2))
		case "SFT": // 1 vendor org, 2 version, 3 product, 4 binary ID
			vendor, ver, prod, bin := e.first(get(f, 1)), e.first(get(f, 2)), e.first(get(f, 3)), e.first(get(f, 4))
			res.Hint(me, "vendor", vendor, "hl7.sft-1", 85)
			res.Hint(me, "software_version", ver, "hl7.sft-2", 85)
			res.Hint(me, "software", prod, "hl7.sft-3", 85)
			d.Software = append(d.Software, strings.Join([]string{vendor, prod, ver, bin}, " / "))
		case "EQU": // 1 equipment instance identifier
			equipment(res, d, me, e, get(f, 1), "hl7.equ-1", 70, equip)
		case "OBX": // 18 equipment instance identifier (repeating)
			for _, r := range e.split(get(f, 18), e.rep) {
				equipment(res, d, me, e, r, "hl7.obx-18", 60, equip)
			}
		case "PID":
			if pk.Opts.PII {
				d.Patient = strings.TrimSpace(e.comps(get(f, 3), 1) + " " + e.comps(get(f, 5), 2))
			}
		}
	}
	if d.Framing != "continuation" && d.MessageType == "" {
		return nil, errors.New("hl7: header without message type")
	}
	if st != nil {
		st.enc = e
		st.open = d.Framing != "bare" && !d.Complete // bare messages have no end marker
	}

	switch {
	case d.AckControlID != "":
		res.Txn = &analysis.Txn{Key: d.AckControlID, Outcome: d.AckCode}
	case d.ControlID != "":
		res.Txn = &analysis.Txn{Key: d.ControlID, Request: true}
		res.Tags = []string{d.MessageType}
		res.Hint(me, "role", "hl7-sender", "hl7.msh", 60)
		res.Hint(peer, "role", "hl7-receiver", "hl7.msh", 60)
	}

	if d.Framing == "continuation" {
		res.Info = fmt.Sprintf("continuation %d segments", len(d.Segments))
	} else {
		res.Info = fmt.Sprintf("%s id=%s %s→%s", d.MessageType, d.ControlID, d.SendingApp, d.ReceivingApp)
		if d.Version != "" {
			res.Info += " v" + d.Version
		}
		if d.AckCode != "" {
			res.Info += " ack=" + d.AckCode
		}
	}
	if !d.Complete && d.Framing != "bare" {
		res.Partial = true
	}
	return res, nil
}

func equipment(res *analysis.Result, d *Detail, me analysis.AssetRef, e enc, v, src string, conf int, seen map[string]bool) {
	id := e.first(v)
	if id == "" || seen[v] {
		return
	}
	seen[v] = true
	if len(d.Equipment) < maxEquip {
		d.Equipment = append(d.Equipment, e.comps(v, 4))
	}
	res.Hint(me, "device_name", id, src, conf)
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// segmentID accepts three upper-case letters/digits starting with a letter
// (Z-segments included).
func segmentID(s string) bool {
	return s[0] >= 'A' && s[0] <= 'Z' && isUpperAlnum(s[1]) && isUpperAlnum(s[2])
}

func isUpperAlnum(c byte) bool { return c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

func get(f []string, i int) string {
	if i < len(f) {
		return f[i]
	}
	return ""
}

func (e enc) split(s string, sep byte) []string { return strings.Split(s, string([]byte{sep})) }

// fields splits a segment so that f[n] is field n. MSH-1 is the field
// separator itself, so it is inserted to keep MSH numbering aligned.
func (e enc) fields(line string) []string {
	f := e.split(line, e.field)
	if strings.HasPrefix(line, "MSH") {
		f = append([]string{f[0], string(e.field)}, f[1:]...)
	}
	return f
}

// first returns the first component of the first repetition, unescaped.
func (e enc) first(s string) string {
	s = e.split(s, e.rep)[0]
	return e.text(e.split(s, e.comp)[0])
}

// comps joins the first n non-empty components with '^'.
func (e enc) comps(s string, n int) string {
	var out []string
	for i, c := range e.split(e.split(s, e.rep)[0], e.comp) {
		if i >= n {
			break
		}
		if c = e.text(c); c != "" {
			out = append(out, c)
		}
	}
	return strings.Join(out, "^")
}

// hd renders a hierarchic designator (namespace^universal ID^type).
func (e enc) hd(f []string, i int) string { return e.comps(get(f, i), 3) }

// text unescapes the delimiter escapes (\F\ \S\ \T\ \R\ \E\), drops other
// escapes (formatting, hex), and applies the character set.
func (e enc) text(s string) string {
	if strings.IndexByte(s, e.esc) >= 0 {
		var b strings.Builder
		for {
			i := strings.IndexByte(s, e.esc)
			if i < 0 {
				b.WriteString(s)
				break
			}
			b.WriteString(s[:i])
			s = s[i+1:]
			j := strings.IndexByte(s, e.esc)
			if j < 0 {
				break
			}
			switch s[:j] {
			case "F":
				b.WriteByte(e.field)
			case "S":
				b.WriteByte(e.comp)
			case "T":
				b.WriteByte(e.sub)
			case "R":
				b.WriteByte(e.rep)
			case "E":
				b.WriteByte(e.esc)
			}
			s = s[j+1:]
		}
		s = b.String()
	}
	if e.latin1 {
		r := make([]rune, len(s))
		for i := 0; i < len(s); i++ {
			r[i] = rune(s[i])
		}
		s = string(r)
	}
	return analysis.Text(s)
}
