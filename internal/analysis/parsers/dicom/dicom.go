// Package dicom decodes the DICOM Upper Layer protocol (PS3.8) per TCP
// segment: association negotiation (AE titles, implementation class UID and
// version, presentation contexts), DIMSE command sets, and a best-effort scan
// of C-STORE datasets for the equipment module. Patient attributes are only
// read with --pii; the User Identity sub-item's content is never read.
package dicom

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/refdata"
)

type Parser struct {
	db *refdata.DB

	mu      sync.Mutex
	senders map[string]map[string]bool // sender → distinct equipment seen in its C-STOREs
}

// New returns the parser; db resolves implementation class UID roots (may be nil).
func New(db *refdata.DB) *Parser { return &Parser{db: db, senders: map[string]map[string]bool{}} }

func (*Parser) Name() string                     { return "dicom" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportTCP} }
func (*Parser) DefaultPorts() []uint16           { return []uint16{104, 11112} }

const (
	maxPDULen  = 64 << 20
	maxRoles   = 16 // SOP-class roles per association message
	maxSenders = 4096
	maxEquip   = 64
)

// pduHeader validates a PDU header at the start of b.
func pduHeader(b []byte) (typ byte, length int, ok bool) {
	if len(b) < 6 || b[0] < 1 || b[0] > 7 || b[1] != 0 {
		return 0, 0, false
	}
	typ, l := b[0], binary.BigEndian.Uint32(b[2:])
	switch typ {
	case 1, 2: // protocol version 1 follows
		ok = l >= 68 && l < maxPDULen && len(b) >= 8 && binary.BigEndian.Uint16(b[6:]) == 1
	case 3, 5, 6, 7:
		ok = l == 4
	case 4:
		ok = l >= 6 && l < maxPDULen
	}
	return typ, int(l), ok
}

func printableAE(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	b := pk.Payload
	typ, l, ok := pduHeader(b)
	switch {
	case !ok:
		return 0
	case (typ == 1 || typ == 2) && len(b) >= 42 && printableAE(b[10:42]):
		return 95
	case typ == 4 && len(b) >= 12:
		if n := int(binary.BigEndian.Uint32(b[6:])); n >= 2 && n <= l-4 && b[11] <= 3 {
			return 60
		}
	}
	return 0 // release/abort/reject are too small to recognise off-port
}

// Detail is the per-packet DICOM summary.
type Detail struct {
	PDUs         []string   `json:"pdus"`
	CalledAE     string     `json:"called_ae,omitempty"`
	CallingAE    string     `json:"calling_ae,omitempty"`
	ImplClassUID string     `json:"impl_class_uid,omitempty"`
	ImplOrg      string     `json:"impl_org,omitempty"`
	ImplVersion  string     `json:"impl_version,omitempty"`
	MaxPDU       uint32     `json:"max_pdu,omitempty"`
	UserIdentity string     `json:"user_identity_type,omitempty"` // type only; content never read
	Contexts     []Context  `json:"contexts,omitempty"`
	Result       string     `json:"result,omitempty"` // A-ASSOCIATE-RJ / A-ABORT
	Commands     []Command  `json:"commands,omitempty"`
	Equipment    *Equipment `json:"equipment,omitempty"`
	Patient      string     `json:"patient,omitempty"` // only with --pii
	Continuation bool       `json:"continuation,omitempty"`
}

type Context struct {
	ID               uint8    `json:"id"`
	AbstractSyntax   string   `json:"abstract_syntax,omitempty"`
	TransferSyntaxes []string `json:"transfer_syntaxes,omitempty"`
	Result           string   `json:"result,omitempty"`
}

type Command struct {
	Command     string `json:"command"`
	MessageID   uint16 `json:"message_id,omitempty"`
	RespondedTo uint16 `json:"responded_to,omitempty"`
	SOPClass    string `json:"sop_class,omitempty"`
	Status      string `json:"status,omitempty"`
	HasDataset  bool   `json:"has_dataset,omitempty"`
}

type Equipment struct {
	Modality     string `json:"modality,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Software     string `json:"software_versions,omitempty"`
	Station      string `json:"station_name,omitempty"`
	Institution  string `json:"institution,omitempty"`
}

type pctx struct {
	abstract, accepted string
}

// flowState is the association as negotiated on this flow.
type flowState struct {
	assoc    bool // a valid PDU was seen: mid-PDU segments are accepted
	contexts map[uint8]*pctx
	storing  int8 // 0 none, 1 client sends C-STORE data, -1 server does (C-GET)
}

type msg struct {
	p        *Parser
	pk       *analysis.Packet
	res      *analysis.Result
	d        *Detail
	st       *flowState
	me, peer analysis.AssetRef
	info     []string
}

func (p *Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	d := &Detail{}
	m := &msg{p: p, pk: pk, res: &analysis.Result{Detail: d}, d: d, me: pk.Sender(), peer: pk.Receiver(),
		st: &flowState{contexts: map[uint8]*pctx{}}}
	if pk.Flow != nil {
		m.st = pk.Flow.State("dicom", func() any { return &flowState{contexts: map[uint8]*pctx{}} }).(*flowState)
	}
	b := pk.Payload
	if _, _, ok := pduHeader(b); !ok {
		if !m.st.assoc {
			return nil, errors.New("dicom: no PDU header")
		}
		// Mid-PDU segment of a known association (large P-DATA).
		d.Continuation, m.res.Confidence = true, 60
		m.info = append(m.info, "P-DATA continuation")
		if m.storingSide() {
			m.dataset(b, "")
		}
		m.res.Info = strings.Join(m.info, " ")
		return m.res, nil
	}
	m.res.Confidence = 85
	for len(b) >= 6 {
		typ, l, ok := pduHeader(b)
		if !ok {
			break
		}
		body := b[6:min(6+l, len(b))]
		d.PDUs = append(d.PDUs, pduTypes[typ])
		var err error
		switch typ {
		case 1, 2:
			err = m.associate(typ, body)
		case 3: // reserved, result, source, reason
			if len(body) >= 4 {
				d.Result = fmt.Sprintf("result=%d source=%d reason=%d", body[1], body[2], body[3])
			}
			m.info = append(m.info, "A-ASSOCIATE-RJ", d.Result)
			m.txn("assoc", false, "rejected")
		case 4:
			err = m.pdata(body)
		case 5:
			m.info = append(m.info, "A-RELEASE-RQ")
			m.txn("release", true, "")
		case 6:
			m.info = append(m.info, "A-RELEASE-RP")
			m.txn("release", false, "released")
		case 7: // reserved(2), source, reason
			if len(body) >= 4 {
				d.Result = fmt.Sprintf("source=%d reason=%d", body[2], body[3])
			}
			m.info = append(m.info, "A-ABORT", d.Result)
		}
		if err != nil {
			if len(d.PDUs) == 1 {
				return nil, err
			}
			m.res.Partial = true
			break
		}
		m.st.assoc = true
		if 6+l > len(b) {
			break // PDU continues in later segments
		}
		b = b[6+l:]
	}
	m.res.Info = strings.Join(m.info, " ")
	return m.res, nil
}

// txn records the first exchange in the segment.
func (m *msg) txn(key string, request bool, outcome string) {
	if m.res.Txn != nil {
		return
	}
	m.res.Txn = &analysis.Txn{Key: key, Request: request, Outcome: outcome}
}

func uid(b []byte) string { return analysis.Text(strings.TrimRight(string(b), "\x00 ")) }

func ae(b []byte) string { return strings.TrimSpace(analysis.Text(string(b))) }

// items walks PS3.8 items/sub-items: type(1), reserved(1), length(2), value.
func items(b []byte, fn func(typ byte, v []byte)) error {
	for len(b) >= 4 {
		n := int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			return errors.New("dicom: item overruns PDU")
		}
		fn(b[0], b[4:4+n])
		b = b[4+n:]
	}
	return nil
}

func (m *msg) associate(typ byte, body []byte) error {
	d := m.d
	if len(body) < 68 {
		return errors.New("dicom: short A-ASSOCIATE")
	}
	if !printableAE(body[4:36]) {
		return errors.New("dicom: AE titles not printable")
	}
	d.CalledAE, d.CallingAE = ae(body[4:20]), ae(body[20:36])
	rq := typ == 1
	if rq {
		m.st.contexts = map[uint8]*pctx{} // a new association
	}
	var roles []string
	accepted := 0
	err := items(body[68:], func(t byte, v []byte) {
		switch t {
		case 0x20, 0x21: // presentation context: id, reserved, result (AC), reserved, sub-items
			if len(v) < 4 {
				return
			}
			c := Context{ID: v[0]}
			if t == 0x21 {
				c.Result = pcResults[min(int(v[2]), len(pcResults)-1)]
			}
			_ = items(v[4:], func(st byte, sv []byte) {
				switch st {
				case 0x30:
					c.AbstractSyntax = sopName(uid(sv))
				case 0x40:
					c.TransferSyntaxes = append(c.TransferSyntaxes, uid(sv))
				}
			})
			pc := m.st.contexts[c.ID]
			if pc == nil {
				pc = &pctx{}
				m.st.contexts[c.ID] = pc
			}
			if rq {
				pc.abstract = c.AbstractSyntax
				if len(roles) < maxRoles {
					roles = append(roles, "dicom-scu:"+c.AbstractSyntax)
				}
			} else if v[2] == 0 {
				accepted++
				if len(c.TransferSyntaxes) > 0 {
					pc.accepted = c.TransferSyntaxes[0]
				}
				c.AbstractSyntax = pc.abstract
				if pc.abstract != "" && len(roles) < maxRoles {
					roles = append(roles, "dicom-scp:"+pc.abstract)
				}
			}
			for i, ts := range c.TransferSyntaxes {
				c.TransferSyntaxes[i] = tsName(ts)
			}
			d.Contexts = append(d.Contexts, c)
		case 0x50: // user information
			_ = items(v, func(st byte, sv []byte) {
				switch st {
				case 0x51:
					if len(sv) == 4 {
						d.MaxPDU = binary.BigEndian.Uint32(sv)
					}
				case 0x52:
					d.ImplClassUID = uid(sv)
				case 0x55:
					d.ImplVersion = analysis.Text(strings.TrimRight(string(sv), "\x00 "))
				case 0x58: // user identity: only the type; the rest may be a password
					if len(sv) > 0 {
						if d.UserIdentity = identityTypes[sv[0]]; d.UserIdentity == "" {
							d.UserIdentity = fmt.Sprint(sv[0])
						}
					}
				}
			})
		}
	})

	// The requestor's own AE is the calling AE; the acceptor's is the called AE.
	own, other := d.CallingAE, d.CalledAE
	if !rq {
		own, other = d.CalledAE, d.CallingAE
	}
	m.res.Confidence = 95
	m.res.Hint(m.me, "device_name", own, "dicom.ae-title", 85)
	m.res.Hint(m.peer, "device_name", other, "dicom.ae-title", 70)
	if d.ImplClassUID != "" && m.p.db != nil {
		org, toolkit := m.p.db.UIDOrg(d.ImplClassUID)
		d.ImplOrg = org
		if toolkit {
			m.res.Hint(m.me, "software", org, "dicom.impl-class-uid", 70)
		} else {
			m.res.Hint(m.me, "vendor", org, "dicom.impl-class-uid", 70)
		}
	}
	m.res.Hint(m.me, "software_version", d.ImplVersion, "dicom.impl-version", 80)
	for _, r := range roles {
		m.res.Hint(m.me, "role", r, "dicom.presentation-context", 60)
	}

	if rq {
		m.info = append(m.info, fmt.Sprintf("A-ASSOCIATE-RQ %s→%s", d.CallingAE, d.CalledAE))
		m.txn("assoc", true, "")
	} else {
		m.info = append(m.info, fmt.Sprintf("A-ASSOCIATE-AC %s→%s %d/%d accepted", d.CalledAE, d.CallingAE, accepted, len(d.Contexts)))
		m.txn("assoc", false, "accepted")
	}
	if d.ImplOrg != "" || d.ImplVersion != "" {
		m.info = append(m.info, strings.TrimSpace(fmt.Sprintf("impl=%s %s", d.ImplOrg, d.ImplVersion)))
	}
	if rq {
		m.info = append(m.info, fmt.Sprintf("%d contexts", len(d.Contexts)))
	}
	return err
}

// pdata walks the PDV items of a P-DATA-TF PDU: length(4), context ID,
// message control header (bit 0: command, bit 1: last fragment), fragment.
func (m *msg) pdata(b []byte) error {
	m.res.Confidence = 90
	first := true
	for len(b) >= 6 {
		n := int(binary.BigEndian.Uint32(b))
		if n < 2 {
			return errors.New("dicom: bad PDV length")
		}
		id, mch := b[4], b[5]
		if mch > 3 {
			return errors.New("dicom: bad message control header")
		}
		frag := b[6:min(4+n, len(b))]
		if mch&1 != 0 {
			m.command(frag)
		} else {
			if first && len(m.d.Commands) == 0 {
				m.info = append(m.info, "P-DATA data")
			}
			if m.storingSide() {
				ts := ""
				if pc := m.st.contexts[id]; pc != nil {
					ts = pc.accepted
				}
				m.dataset(frag, ts)
			}
		}
		first = false
		if 4+n > len(b) {
			break
		}
		b = b[4+n:]
	}
	return nil
}

// command decodes a DIMSE command set (always Implicit VR Little Endian).
func (m *msg) command(b []byte) {
	var c Command
	field := uint16(0xffff)
	dataset := uint16(0x0101)
	var st uint16
	hasStatus := false
	for len(b) >= 8 {
		g, e, n := binary.LittleEndian.Uint16(b), binary.LittleEndian.Uint16(b[2:]), int(binary.LittleEndian.Uint32(b[4:]))
		if g != 0 || n > len(b)-8 {
			break
		}
		v := b[8 : 8+n]
		us := func() uint16 {
			if len(v) >= 2 {
				return binary.LittleEndian.Uint16(v)
			}
			return 0
		}
		switch e {
		case 0x0002, 0x0003:
			if c.SOPClass == "" {
				c.SOPClass = sopName(uid(v))
			}
		case 0x0100:
			field = us()
		case 0x0110:
			c.MessageID = us()
		case 0x0120:
			c.RespondedTo = us()
		case 0x0800:
			dataset = us()
		case 0x0900:
			st, hasStatus = us(), true
		}
		b = b[8+n:]
	}
	if field == 0xffff {
		return
	}
	c.Command, c.HasDataset = commandName(field), dataset != 0x0101
	m.d.Commands = append(m.d.Commands, c)
	desc := []string{"P-DATA", c.Command}
	if field&0x8000 == 0 {
		desc = append(desc, fmt.Sprintf("msg=%d", c.MessageID))
		m.res.Tags = append(m.res.Tags, c.Command)
		m.txn(fmt.Sprintf("msg:%d", c.MessageID), true, "")
		if c.SOPClass != "" && field != 0x0030 { // C-ECHO says nothing about the device
			m.res.Hint(m.me, "role", "dicom-scu:"+c.SOPClass, "dicom.dimse", 60)
		}
		if field == 0x0001 && c.HasDataset { // C-STORE: the sender's datasets follow
			m.st.storing = 1
			if !m.pk.FromClient() {
				m.st.storing = -1
			}
		}
	} else {
		desc = append(desc, fmt.Sprintf("msg=%d", c.RespondedTo))
		if hasStatus {
			name, pending := status(st)
			c.Status = name
			m.d.Commands[len(m.d.Commands)-1].Status = name
			if !pending { // C-FIND/C-GET pending responses precede the final one
				m.txn(fmt.Sprintf("msg:%d", c.RespondedTo), false, name)
			}
			desc = append(desc, name)
		}
	}
	if c.SOPClass != "" {
		desc = append(desc, c.SOPClass)
	}
	if len(m.d.Commands) == 1 {
		m.info = append(m.info, strings.Join(desc, " "))
	}
}

func (m *msg) storingSide() bool {
	switch m.st.storing {
	case 1:
		return m.pk.FromClient()
	case -1:
		return !m.pk.FromClient()
	}
	return false
}
