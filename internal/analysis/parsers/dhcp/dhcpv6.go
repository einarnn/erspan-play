package dhcp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
)

const maxRelayDepth = 8

// v6Framing reports whether b looks like a DHCPv6 message: a known message
// type followed by options that exactly fill the payload.
func v6Framing(b []byte) bool {
	if len(b) < 4 || b[0] < 1 || b[0] > 13 {
		return false
	}
	off := 4
	if b[0] >= 12 {
		off = 34
	}
	if len(b) <= off {
		return false
	}
	for off < len(b) {
		if len(b)-off < 4 {
			return false
		}
		off += 4 + int(binary.BigEndian.Uint16(b[off+2:]))
	}
	return off == len(b)
}

func clientMsg(t layers.DHCPv6MsgType) bool {
	switch t {
	case layers.DHCPv6MsgTypeSolicit, layers.DHCPv6MsgTypeRequest, layers.DHCPv6MsgTypeConfirm,
		layers.DHCPv6MsgTypeRenew, layers.DHCPv6MsgTypeRebind, layers.DHCPv6MsgTypeRelease,
		layers.DHCPv6MsgTypeDecline, layers.DHCPv6MsgTypeInformationRequest:
		return true
	}
	return false
}

func (p *Parser) parse6(pk *analysis.Packet) (*analysis.Result, error) {
	m := &layers.DHCPv6{}
	if err := m.DecodeFromBytes(pk.Payload, gopacket.NilDecodeFeedback); err != nil {
		return nil, fmt.Errorf("dhcpv6: %w", err)
	}
	relayed := false
	for depth := 0; m.MsgType == layers.DHCPv6MsgTypeRelayForward || m.MsgType == layers.DHCPv6MsgTypeRelayReply; depth++ {
		inner := option(m, layers.DHCPv6OptRelayMessage)
		if inner == nil || depth == maxRelayDepth {
			return nil, errors.New("dhcpv6: relay message without inner message")
		}
		relayed = true
		m = &layers.DHCPv6{}
		if err := m.DecodeFromBytes(inner, gopacket.NilDecodeFeedback); err != nil {
			return nil, fmt.Errorf("dhcpv6 relayed: %w", err)
		}
	}
	if m.MsgType < layers.DHCPv6MsgTypeSolicit || m.MsgType > layers.DHCPv6MsgTypeInformationRequest {
		return nil, fmt.Errorf("dhcpv6: message type %d", m.MsgType)
	}
	d := &Detail{Version: 6, MsgType: m.MsgType.String(), Xid: fmt.Sprintf("0x%06x", m.TransactionID)}
	conf := 60
	if isV6Port(pk) {
		conf = 90
	}
	res := &analysis.Result{Confidence: conf, Detail: d}

	duid := option(m, layers.DHCPv6OptClientID)
	d.DUID = hex.EncodeToString(duid)
	duidMAC, duidPEN := parseDUID(duid)
	var client analysis.AssetRef
	switch {
	case duidMAC != "":
		client.MAC, d.ClientMAC = duidMAC, duidMAC
	case clientMsg(m.MsgType) && !relayed:
		client = pk.Sender()
	}

	var vendorPEN uint32
	var vendorData []string
	var ias []string
	for _, o := range m.Options {
		b := o.Data
		switch o.Code {
		case layers.DHCPv6OptVendorClass: // enterprise(4) then len(2)+data entries
			if len(b) >= 4 {
				vendorPEN = binary.BigEndian.Uint32(b)
				vendorData = lengthPrefixed(b[4:])
			}
		case layers.DHCPv6OptUserClass:
			d.UserClass = strings.Join(lengthPrefixed(b), ",")
		case layers.DHCPv6OptClientFQDN: // flags(1) then wire-format name
			if len(b) > 1 {
				d.FQDN = fqdn(true, b[1:])
			}
		case layers.DHCPv6OptOro:
			var codes []string
			for i := 0; i+1 < len(b); i += 2 {
				codes = append(codes, fmt.Sprint(binary.BigEndian.Uint16(b[i:])))
			}
			d.ParamList = strings.Join(codes, ",")
		case layers.DHCPv6OptIANA: // IAID(4) T1(4) T2(4) then options
			if len(b) > 12 {
				ias = append(ias, iaAddrs(b[12:])...)
			}
		}
	}
	d.VendorClass = strings.Join(vendorData, ",")
	d.Enterprise = max(vendorPEN, duidPEN)
	d.YourIP = strings.Join(ias, ",")

	if clientMsg(m.MsgType) {
		res.Hint(client, "hostname", d.FQDN, "dhcpv6.opt39", 85)
		res.Hint(client, "software", d.VendorClass, "dhcpv6.opt16", 60)
		if d.ParamList != "" {
			res.Hint(client, "fingerprint", "dhcp6oro:"+d.ParamList, "dhcpv6.oro", 60)
		}
		p.enterprise(res, client, vendorPEN, "dhcpv6.opt16")
		p.enterprise(res, client, duidPEN, "dhcpv6.duid-en")
	}
	if m.MsgType == layers.DHCPv6MsgTypeReply {
		for _, a := range ias {
			res.Hint(client, "ip", a, "dhcpv6.reply.iaaddr", 90)
		}
	}

	tag := strings.ToUpper(d.MsgType)
	key := d.Xid + "|" + d.DUID
	switch {
	case clientMsg(m.MsgType):
		res.Txn = &analysis.Txn{Key: key, Request: true, Global: true}
	case m.MsgType == layers.DHCPv6MsgTypeAdvertise || m.MsgType == layers.DHCPv6MsgTypeReply:
		res.Txn = &analysis.Txn{Key: key, Global: true, Outcome: tag}
	}
	if res.Txn == nil || res.Txn.Request {
		res.Tags = []string{tag} // the flow table counts response outcomes itself
	}

	res.Info = fmt.Sprintf("v6 %s xid=%s", tag, d.Xid)
	if relayed {
		res.Info += " (relayed)"
	}
	if d.ClientMAC != "" {
		res.Info += " mac=" + d.ClientMAC
	}
	if d.YourIP != "" {
		res.Info += " addr=" + d.YourIP
	}
	if d.FQDN != "" {
		res.Info += " host=" + d.FQDN
	}
	return res, nil
}

func option(m *layers.DHCPv6, code layers.DHCPv6Opt) []byte {
	for _, o := range m.Options {
		if o.Code == code {
			return o.Data
		}
	}
	return nil
}

// parseDUID returns the MAC of an Ethernet LLT/LL DUID, or the enterprise
// number of an EN DUID.
func parseDUID(b []byte) (mac string, pen uint32) {
	if len(b) < 4 {
		return "", 0
	}
	switch binary.BigEndian.Uint16(b) {
	case 1: // LLT: hwtype(2) time(4) lladdr
		if binary.BigEndian.Uint16(b[2:]) == 1 && len(b) == 14 {
			return net.HardwareAddr(b[8:14]).String(), 0
		}
	case 2: // EN: enterprise(4) identifier
		if len(b) >= 6 {
			return "", binary.BigEndian.Uint32(b[2:])
		}
	case 3: // LL: hwtype(2) lladdr
		if binary.BigEndian.Uint16(b[2:]) == 1 && len(b) == 10 {
			return net.HardwareAddr(b[4:10]).String(), 0
		}
	}
	return "", 0
}

// lengthPrefixed splits a sequence of len(2)+data items into strings.
func lengthPrefixed(b []byte) []string {
	var out []string
	for len(b) >= 2 {
		n := int(binary.BigEndian.Uint16(b))
		if 2+n > len(b) {
			break
		}
		if s := analysis.Text(string(b[2 : 2+n])); s != "" {
			out = append(out, s)
		}
		b = b[2+n:]
	}
	return out
}

// iaAddrs extracts IAADDR (option 5) addresses from IA_NA sub-options.
func iaAddrs(b []byte) []string {
	var out []string
	for len(b) >= 4 {
		code, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			break
		}
		if code == uint16(layers.DHCPv6OptIAAddr) && n >= 24 {
			a, _ := netip.AddrFromSlice(b[4:20])
			out = append(out, a.String())
		}
		b = b[4+n:]
	}
	return out
}
