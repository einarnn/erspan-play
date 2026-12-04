// Package bacnet decodes BACnet/IP (BVLC over UDP) and BACnet/Ethernet
// (802.2 LLC SAP 0x82) frames: BVLC, NPDU and APDU headers, and the services
// that identify devices (I-Am, I-Have, ReadProperty(-Multiple) acks and
// WriteProperty on the device object). Devices behind BACnet routers (e.g.
// MS/TP controllers) are reported with AssetRef.Sub = "bacnet:NET:ADDR".
package bacnet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/refdata"
)

type Parser struct{ db *refdata.DB }

// New returns the parser; db resolves ASHRAE vendor IDs (may be nil).
func New(db *refdata.DB) *Parser { return &Parser{db: db} }

func (*Parser) Name() string { return "bacnet" }
func (*Parser) Transports() []analysis.Transport {
	return []analysis.Transport{analysis.TransportUDP, analysis.TransportL2}
}

func (*Parser) DefaultPorts() []uint16 {
	ps := make([]uint16, 0, 16)
	for p := uint16(47808); p <= 47823; p++ {
		ps = append(ps, p)
	}
	return ps
}

const maxValues = 64 // property values kept in Detail with --values

func isLLC(pk *analysis.Packet) bool {
	return pk.Transport == analysis.TransportL2 && pk.LLC != nil && pk.LLC.DSAP == 0x82 && pk.LLC.SSAP == 0x82
}

func carriesNPDU(fn byte) bool { return fn == 4 || fn == 9 || fn == 10 || fn == 11 }

func (*Parser) Sniff(pk *analysis.Packet) int {
	if pk.Transport == analysis.TransportL2 {
		if isLLC(pk) && len(pk.L2Payload) >= 2 && pk.L2Payload[0] == 1 {
			return 100
		}
		return 0
	}
	b := pk.Payload
	if len(b) < 4 || b[0] != 0x81 || int(b[1]) >= len(bvlcFunctions) {
		return 0
	}
	if l := int(binary.BigEndian.Uint16(b[2:])); l != len(b) && !(pk.Incomplete() && l > len(b)) {
		return 0
	}
	if !carriesNPDU(b[1]) {
		return 70
	}
	off := 4
	if b[1] == 4 {
		off = 10
	}
	if len(b) > off && b[off] == 1 {
		return 90
	}
	return 0
}

// Detail is the per-packet BACnet summary.
type Detail struct {
	BVLC         string            `json:"bvlc,omitempty"`        // empty for BACnet/Ethernet
	OrigSource   string            `json:"orig_source,omitempty"` // Forwarded-NPDU originator
	SourceNet    string            `json:"source_net,omitempty"`  // "NET:ADDR" (hex address)
	DestNet      string            `json:"dest_net,omitempty"`
	NetMessage   string            `json:"network_message,omitempty"`
	Networks     []uint16          `json:"networks,omitempty"` // I-Am-Router-To-Network
	PDU          string            `json:"pdu,omitempty"`
	Service      string            `json:"service,omitempty"`
	InvokeID     *uint8            `json:"invoke_id,omitempty"`
	Segmented    bool              `json:"segmented,omitempty"`
	Object       string            `json:"object,omitempty"`
	Property     string            `json:"property,omitempty"`
	VendorID     *uint64           `json:"vendor_id,omitempty"`
	MaxAPDU      uint64            `json:"max_apdu,omitempty"`
	Segmentation string            `json:"segmentation,omitempty"`
	ObjectName   string            `json:"object_name,omitempty"` // I-Have
	Properties   map[string]string `json:"properties,omitempty"`  // device-object properties seen
	Values       []string          `json:"values,omitempty"`      // other objects, only with --values
	Error        string            `json:"error,omitempty"`
}

// msg carries per-frame parse state.
type msg struct {
	pk       *analysis.Packet
	res      *analysis.Result
	d        *Detail
	me, peer analysis.AssetRef // sender and destination device
	info     []string
}

func (p *Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	d := &Detail{}
	m := &msg{pk: pk, res: &analysis.Result{Confidence: 90, Detail: d}, d: d, me: pk.Sender(), peer: pk.Receiver()}
	var npdu []byte
	if pk.Transport == analysis.TransportL2 {
		if !isLLC(pk) {
			return nil, errors.New("bacnet: not LLC SAP 0x82")
		}
		npdu = pk.L2Payload
	} else {
		b := pk.Payload
		if len(b) < 4 || b[0] != 0x81 || int(b[1]) >= len(bvlcFunctions) {
			return nil, errors.New("bacnet: not a BVLC header")
		}
		fn, l := b[1], int(binary.BigEndian.Uint16(b[2:]))
		if l < 4 || (l != len(b) && !(pk.Incomplete() && l > len(b))) {
			return nil, fmt.Errorf("bacnet: BVLC length %d, payload %d", l, len(b))
		}
		b = b[4:min(l, len(b))]
		d.BVLC = bvlcFunctions[fn]
		switch {
		case fn == 4: // Forwarded-NPDU: original B/IP address, then the NPDU
			if len(b) < 6 {
				return nil, errors.New("bacnet: short Forwarded-NPDU")
			}
			ip, _ := netip.AddrFromSlice(b[:4])
			d.OrigSource = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[4:])).String()
			m.res.Hint(pk.Sender(), "role", "bacnet-bbmd", "bacnet.bvlc", 70)
			m.me = analysis.AssetRef{IP: ip.String()}
			npdu = b[6:]
		case carriesNPDU(fn):
			npdu = b
		default: // BVLC management: no NPDU
			if fn == 5 || fn == 9 { // Register-Foreign-Device / Distribute-Broadcast go to a BBMD
				m.res.Hint(pk.Receiver(), "role", "bacnet-bbmd", "bacnet.bvlc", 70)
			}
			m.res.Info = d.BVLC
			return m.res, nil
		}
	}
	apdu, err := m.npdu(npdu)
	if err != nil {
		return nil, err
	}
	if apdu != nil {
		if err := p.apdu(m, apdu); err != nil {
			if m.d.PDU == "" {
				return nil, err
			}
			m.res.Partial = true // the header decoded; service data did not
		}
	}
	m.res.Info = strings.Join(m.info, " ")
	if d.SourceNet != "" {
		m.res.Info += " from net " + d.SourceNet
	}
	return m.res, nil
}

// npdu decodes the network layer header, returning the APDU (nil for
// network-layer messages).
func (m *msg) npdu(b []byte) ([]byte, error) {
	if len(b) < 2 || b[0] != 1 {
		return nil, errors.New("bacnet: not an NPDU (version 1)")
	}
	ctrl, off := b[1], 2
	addr := func() (string, error) {
		if len(b) < off+3 {
			return "", errors.New("bacnet: short NPDU address")
		}
		net, n := binary.BigEndian.Uint16(b[off:]), int(b[off+2])
		if len(b) < off+3+n {
			return "", errors.New("bacnet: short NPDU address")
		}
		s := fmt.Sprintf("%d:%x", net, b[off+3:off+3+n])
		off += 3 + n
		return s, nil
	}
	var err error
	if ctrl&0x20 != 0 {
		if m.d.DestNet, err = addr(); err != nil {
			return nil, err
		}
	}
	if ctrl&0x08 != 0 {
		if m.d.SourceNet, err = addr(); err != nil {
			return nil, err
		}
		// The frame was routed: the IP/MAC sender is a BACnet router and
		// the originating device sits behind it.
		m.res.Hint(m.me, "role", "bacnet-router", "bacnet.npdu.snet", 70)
		m.me.Sub = "bacnet:" + m.d.SourceNet
	}
	if ctrl&0x20 != 0 {
		off++ // hop count
		if !strings.HasPrefix(m.d.DestNet, "65535:") {
			m.peer.Sub = "bacnet:" + m.d.DestNet
		}
	}
	if len(b) < off {
		return nil, errors.New("bacnet: short NPDU")
	}
	if ctrl&0x80 == 0 {
		return b[off:], nil
	}
	if len(b) < off+1 {
		return nil, errors.New("bacnet: short network message")
	}
	t := b[off]
	off++
	if t >= 0x80 {
		off += 2 // vendor ID
	}
	m.d.NetMessage = netMessages[t]
	if m.d.NetMessage == "" {
		m.d.NetMessage = fmt.Sprintf("network-message-%#x", t)
	}
	m.info = append(m.info, m.d.NetMessage)
	if t == 0x01 { // I-Am-Router-To-Network: list of reachable networks
		m.res.Hint(m.me, "role", "bacnet-router", "bacnet.i-am-router", 90)
		for i := off; i+1 < len(b); i += 2 {
			m.d.Networks = append(m.d.Networks, binary.BigEndian.Uint16(b[i:]))
		}
		if len(m.d.Networks) > 0 {
			m.info = append(m.info, fmt.Sprintf("nets=%v", m.d.Networks))
		}
	}
	m.res.Tags = []string{m.d.NetMessage}
	return nil, nil
}

func (p *Parser) apdu(m *msg, b []byte) error {
	if len(b) < 2 {
		return errors.New("bacnet: short APDU")
	}
	d := m.d
	typ := int(b[0] >> 4)
	d.PDU = name(pduTypes, typ, "pdu")
	invoke := func(i int) { v := b[i]; d.InvokeID = &v }
	respond := func(outcome string) {
		m.res.Txn = &analysis.Txn{Key: fmt.Sprintf("%d|%s", *d.InvokeID, d.SourceNet), Outcome: outcome}
	}
	switch typ {
	case 0: // Confirmed-Request: flags, max segs/APDU, invoke ID, [seq, window], service
		if len(b) < 4 {
			return errors.New("bacnet: short confirmed request")
		}
		invoke(2)
		off := 3
		if b[0]&0x08 != 0 {
			d.Segmented, off = true, 5
		}
		if len(b) <= off {
			return errors.New("bacnet: short confirmed request")
		}
		svc := int(b[off])
		d.Service = name(confirmed, svc, "service")
		m.info = append(m.info, d.Service)
		m.res.Tags = []string{d.Service}
		m.res.Txn = &analysis.Txn{Key: fmt.Sprintf("%d|%s", *d.InvokeID, d.DestNet), Request: true}
		m.res.Hint(m.me, "role", "bacnet-client", "bacnet.confirmed-request", 70)
		m.res.Hint(m.peer, "role", "bacnet-server", "bacnet.confirmed-request", 70)
		if d.Segmented && b[3] != 0 {
			return nil // later segments: service data is mid-stream
		}
		return p.confirmedRequest(m, svc, b[off+1:])
	case 1: // Unconfirmed-Request
		svc := int(b[1])
		d.Service = name(unconfirmed, svc, "service")
		m.info = append(m.info, d.Service)
		m.res.Tags = []string{d.Service}
		switch svc {
		case svcIAm:
			return p.iAm(m, b[2:])
		case svcIHave:
			return p.iHave(m, b[2:])
		}
		return nil
	case 2: // SimpleACK: invoke, service
		if len(b) < 3 {
			return errors.New("bacnet: short SimpleACK")
		}
		invoke(1)
		d.Service = name(confirmed, int(b[2]), "service")
		m.info = append(m.info, "SimpleACK", d.Service)
		respond("ACK")
		return nil
	case 3: // ComplexACK: flags, invoke, [seq, window], service
		invoke(1)
		off := 2
		if b[0]&0x08 != 0 {
			d.Segmented, off = true, 4
		}
		if len(b) <= off {
			return errors.New("bacnet: short ComplexACK")
		}
		svc := int(b[off])
		d.Service = name(confirmed, svc, "service")
		m.info = append(m.info, "ComplexACK", d.Service)
		respond("ACK")
		m.res.Hint(m.me, "role", "bacnet-server", "bacnet.complex-ack", 70)
		if d.Segmented && b[2] != 0 {
			return nil
		}
		return p.complexACK(m, svc, b[off+1:])
	case 4: // SegmentACK
		invoke(1)
		m.info = append(m.info, d.PDU)
		return nil
	case 5: // Error: invoke, service, error class, error code
		if len(b) < 3 {
			return errors.New("bacnet: short Error")
		}
		invoke(1)
		d.Service = name(confirmed, int(b[2]), "service")
		d.Error = "error"
		rest := b[3:]
		if t, r, err := readTag(rest); err == nil && t.is(0, true) && t.open { // some services wrap it in [0]
			rest = r
		}
		if c, r, err := expect(rest, appEnum, false); err == nil {
			if code, _, err := expect(r, appEnum, false); err == nil {
				cn := errorCodes[code.uint()]
				if cn == "" {
					cn = fmt.Sprint(code.uint())
				}
				d.Error = name(errorClasses, int(c.uint()), "class") + "/" + cn
			}
		}
		m.info = append(m.info, "Error", d.Service, d.Error)
		respond("Error:" + d.Error)
		return nil
	case 6, 7: // Reject, Abort: invoke, reason
		if len(b) < 3 {
			return errors.New("bacnet: short " + d.PDU)
		}
		invoke(1)
		d.Error = fmt.Sprintf("reason %d", b[2])
		m.info = append(m.info, d.PDU, d.Error)
		respond(d.PDU)
		return nil
	}
	return fmt.Errorf("bacnet: PDU type %d", typ)
}

func (p *Parser) iAm(m *msg, b []byte) error {
	t, b, err := expect(b, appObjectID, false)
	if err != nil {
		return err
	}
	typ, inst, _ := objectID(t.data)
	m.d.Object = objectName(typ, inst)
	m.info = append(m.info, m.d.Object)
	if typ == objDevice {
		m.res.Hint(m.me, "device_id", "bacnet:"+strconv.FormatUint(uint64(inst), 10), "bacnet.i-am", 90)
	}
	if t, b, err = expect(b, appUnsigned, false); err != nil {
		return err
	}
	m.d.MaxAPDU = t.uint()
	if t, b, err = expect(b, appEnum, false); err != nil {
		return err
	}
	m.d.Segmentation = name(segmentation, int(t.uint()), "segmentation")
	if t, _, err = expect(b, appUnsigned, false); err != nil {
		return err
	}
	p.vendorID(m, m.me, t.uint(), "bacnet.i-am.vendor-id", 80)
	return nil
}

func (p *Parser) vendorID(m *msg, subject analysis.AssetRef, id uint64, src string, conf int) {
	m.d.VendorID = &id
	v := ""
	if p.db != nil && id <= 0xffff {
		v = p.db.BACnetVendor(uint32(id))
	}
	m.res.Hint(subject, "vendor", v, src, conf)
	if v == "" {
		v = "?"
	}
	m.info = append(m.info, fmt.Sprintf("vendor=%s (%d)", v, id))
}

func (p *Parser) iHave(m *msg, b []byte) error {
	t, b, err := expect(b, appObjectID, false)
	if err != nil {
		return err
	}
	if typ, inst, _ := objectID(t.data); typ == objDevice {
		m.res.Hint(m.me, "device_id", "bacnet:"+strconv.FormatUint(uint64(inst), 10), "bacnet.i-have", 90)
	}
	if t, b, err = expect(b, appObjectID, false); err != nil {
		return err
	}
	typ, inst, _ := objectID(t.data)
	m.d.Object = objectName(typ, inst)
	if t, _, err = expect(b, appChars, false); err != nil {
		return err
	}
	m.d.ObjectName = charString(t.data)
	m.info = append(m.info, m.d.Object, strconv.Quote(m.d.ObjectName))
	return nil
}

// objectProperty reads the [0] object identifier, [1] property and optional
// [2] array index that start ReadProperty/WriteProperty and their acks.
func objectProperty(b []byte) (typ int, inst uint32, prop uint64, rest []byte, err error) {
	t, b, err := expect(b, 0, true)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	typ, inst, ok := objectID(t.data)
	if !ok {
		return 0, 0, 0, nil, errors.New("bacnet: bad object identifier")
	}
	if t, b, err = expect(b, 1, true); err != nil {
		return 0, 0, 0, nil, err
	}
	prop = t.uint()
	if t, r, err := readTag(b); err == nil && t.is(2, true) {
		b = r // array index
	}
	return typ, inst, prop, b, nil
}

func (p *Parser) confirmedRequest(m *msg, svc int, b []byte) error {
	switch svc {
	case svcReadProperty:
		typ, inst, prop, _, err := objectProperty(b)
		if err != nil {
			return err
		}
		m.d.Object, m.d.Property = objectName(typ, inst), propName(prop)
		m.info = append(m.info, m.d.Object, m.d.Property)
	case svcReadPropertyMultiple: // ([0] object, [1] { [0] prop [1] index }...)...
		t, b, err := expect(b, 0, true)
		if err != nil {
			return err
		}
		typ, inst, _ := objectID(t.data)
		m.d.Object = objectName(typ, inst)
		var props []string
		if t, b, err = readTag(b); err == nil && t.open && t.num == 1 {
			for {
				if t, b, err = readTag(b); err != nil || t.close {
					break
				}
				if t.is(0, true) {
					props = append(props, propName(t.uint()))
				}
			}
		}
		m.d.Property = strings.Join(props, ",")
		m.info = append(m.info, m.d.Object, m.d.Property)
		return err
	case svcWriteProperty: // object, property, [3] value, [4] priority
		typ, inst, prop, b, err := objectProperty(b)
		if err != nil {
			return err
		}
		m.d.Object, m.d.Property = objectName(typ, inst), propName(prop)
		m.info = append(m.info, m.d.Object, m.d.Property)
		t, b, err := readTag(b)
		if err != nil || !t.open || t.num != 3 {
			return errors.New("bacnet: WriteProperty without value")
		}
		vals, _, err := values(b, 3)
		p.property(m, m.peer, 70, typ, inst, prop, vals)
		return err
	}
	return nil
}

func (p *Parser) complexACK(m *msg, svc int, b []byte) error {
	switch svc {
	case svcReadProperty: // object, property, [3] value
		typ, inst, prop, b, err := objectProperty(b)
		if err != nil {
			return err
		}
		m.d.Object, m.d.Property = objectName(typ, inst), propName(prop)
		t, b, err := readTag(b)
		if err != nil || !t.open || t.num != 3 {
			return errors.New("bacnet: ReadProperty-ACK without value")
		}
		vals, _, err := values(b, 3)
		p.property(m, m.me, 90, typ, inst, prop, vals)
		m.info = append(m.info, m.d.Object, m.d.Property+"="+strconv.Quote(strings.Join(vals, ",")))
		return err
	case svcReadPropertyMultiple: // ([0] object, [1] ([2] prop, [3] index, [4] value | [5] error)...)...
		var objs []string
		for len(b) > 0 {
			t, rest, err := expect(b, 0, true)
			if err != nil {
				return err
			}
			typ, inst, _ := objectID(t.data)
			objs = append(objs, objectName(typ, inst))
			if t, rest, err = readTag(rest); err != nil || !t.open || t.num != 1 {
				return errors.New("bacnet: RPM-ACK without results")
			}
			for {
				if t, rest, err = readTag(rest); err != nil {
					return err
				}
				if t.close {
					break
				}
				if !t.is(2, true) {
					return errors.New("bacnet: RPM-ACK result without property")
				}
				prop := t.uint()
				if t, rest, err = readTag(rest); err == nil && t.is(3, true) {
					t, rest, err = readTag(rest)
				}
				if err != nil || !t.open {
					return errors.New("bacnet: RPM-ACK result without value")
				}
				var vals []string
				if vals, rest, err = values(rest, t.num); err != nil {
					return err
				}
				if t.num == 4 {
					p.property(m, m.me, 90, typ, inst, prop, vals)
				}
			}
			b = rest
		}
		m.d.Object = strings.Join(objs, ",")
		m.info = append(m.info, m.d.Object)
		if n := len(m.d.Properties); n > 0 {
			m.info = append(m.info, fmt.Sprintf("(%d device properties)", n))
		}
	}
	return nil
}

// property records one property value: identity hints for the device
// object, bulk values only with --values.
func (p *Parser) property(m *msg, subject analysis.AssetRef, conf, typ int, inst uint32, prop uint64, vals []string) {
	v := strings.Join(vals, ",")
	if typ != objDevice {
		if m.pk.Opts.Values && len(m.d.Values) < maxValues {
			m.d.Values = append(m.d.Values, objectName(typ, inst)+" "+propName(prop)+"="+v)
		}
		return
	}
	if m.d.Properties == nil {
		m.d.Properties = map[string]string{}
	}
	m.d.Properties[propName(prop)] = v
	m.res.Hint(subject, "device_id", "bacnet:"+strconv.FormatUint(uint64(inst), 10), "bacnet."+propName(prop), conf)
	if f := identity[prop]; f != "" {
		m.res.Hint(subject, f, v, "bacnet."+propName(prop), conf)
	}
	if prop == propVendorIdentifier && len(vals) == 1 {
		if id, err := strconv.ParseUint(vals[0], 10, 32); err == nil {
			p.vendorID(m, subject, id, "bacnet.vendor-identifier", conf)
		}
	}
}
