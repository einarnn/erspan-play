// Package dhcp extracts client identity from DHCPv4 and DHCPv6 messages.
// The client hardware address (chaddr, or the DUID's link-layer address) is
// the hint subject: the frame's source MAC may belong to a relay.
package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/refdata"
)

type Parser struct{ db *refdata.DB }

// New returns the parser; db resolves IANA enterprise numbers (may be nil).
func New(db *refdata.DB) *Parser { return &Parser{db: db} }

func (*Parser) Name() string                     { return "dhcp" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportUDP} }
func (*Parser) DefaultPorts() []uint16           { return []uint16{67, 68, 546, 547} }

var cookie = []byte{0x63, 0x82, 0x53, 0x63}

func isV4(b []byte) bool {
	return len(b) >= 240 && bytes.Equal(b[236:240], cookie) && (b[0] == 1 || b[0] == 2)
}

func isV6Port(pk *analysis.Packet) bool {
	return pk.SrcPort == 546 || pk.SrcPort == 547 || pk.DstPort == 546 || pk.DstPort == 547
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	switch {
	case isV4(pk.Payload):
		return 95
	case v6Framing(pk.Payload):
		return 60
	}
	return 0
}

// Detail is the per-packet DHCP summary.
type Detail struct {
	Version     int    `json:"version"` // 4 or 6
	MsgType     string `json:"msg_type"`
	Xid         string `json:"xid"`
	ClientMAC   string `json:"client_mac,omitempty"`
	DUID        string `json:"duid,omitempty"`
	ClientIP    string `json:"client_ip,omitempty"`
	YourIP      string `json:"your_ip,omitempty"` // v4 yiaddr, v6 IA addresses
	RelayIP     string `json:"relay_ip,omitempty"`
	ServerID    string `json:"server_id,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	FQDN        string `json:"fqdn,omitempty"`
	VendorClass string `json:"vendor_class,omitempty"`
	UserClass   string `json:"user_class,omitempty"`
	Enterprise  uint32 `json:"enterprise,omitempty"`
	ParamList   string `json:"param_request_list,omitempty"`
}

func (p *Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	if isV4(pk.Payload) {
		return p.parse4(pk)
	}
	if isV6Port(pk) || v6Framing(pk.Payload) {
		return p.parse6(pk)
	}
	return nil, errors.New("dhcp: no magic cookie")
}

func (p *Parser) parse4(pk *analysis.Packet) (*analysis.Result, error) {
	m := &layers.DHCPv4{}
	if err := m.DecodeFromBytes(pk.Payload, gopacket.NilDecodeFeedback); err != nil {
		return nil, fmt.Errorf("dhcpv4: %w", err)
	}
	d := &Detail{Version: 4, Xid: fmt.Sprintf("0x%08x", m.Xid)}
	res := &analysis.Result{Confidence: 95, Detail: d}
	var client analysis.AssetRef
	if m.HardwareType == layers.LinkTypeEthernet && len(m.ClientHWAddr) == 6 {
		d.ClientMAC = m.ClientHWAddr.String()
		client.MAC = d.ClientMAC
	}
	for _, ip := range []struct {
		dst *string
		ip  net.IP
	}{{&d.ClientIP, m.ClientIP}, {&d.YourIP, m.YourClientIP}, {&d.RelayIP, m.RelayAgentIP}} {
		if a, ok := netip.AddrFromSlice(ip.ip.To4()); ok && !a.IsUnspecified() {
			*ip.dst = a.String()
		}
	}

	var msgType layers.DHCPMsgType
	request := m.Operation == layers.DHCPOpRequest
	for _, o := range m.Options {
		switch o.Type {
		case layers.DHCPOptMessageType:
			if len(o.Data) == 1 {
				msgType = layers.DHCPMsgType(o.Data[0])
			}
		case layers.DHCPOptServerID:
			if a, ok := netip.AddrFromSlice(o.Data); ok {
				d.ServerID = a.String()
			}
		case layers.DHCPOptHostname:
			d.Hostname = analysis.Text(string(o.Data))
		case layers.DHCPOptClassID:
			d.VendorClass = analysis.Text(string(o.Data))
		case 77: // user class (RFC 3004); often sent as a bare string
			d.UserClass = analysis.Text(string(o.Data))
		case 81: // client FQDN: flags, rcode1, rcode2, name
			if len(o.Data) > 3 {
				d.FQDN = fqdn(o.Data[0]&0x04 != 0, o.Data[3:])
			}
		case layers.DHCPOptParamsRequest:
			d.ParamList = joinBytes(o.Data)
		case 124, 125: // vendor-identifying vendor class / vendor-specific info
			if len(o.Data) >= 4 && d.Enterprise == 0 {
				d.Enterprise = binary.BigEndian.Uint32(o.Data)
			}
		}
	}
	d.MsgType = msgType.String()
	if msgType == layers.DHCPMsgTypeUnspecified {
		d.MsgType = "BOOTP"
		if !request {
			d.MsgType = "BOOTP-Reply"
		}
	}

	if request { // client-supplied identity
		res.Hint(client, "hostname", d.Hostname, "dhcp.opt12", 85)
		res.Hint(client, "hostname", d.FQDN, "dhcp.opt81", 85)
		res.Hint(client, "software", d.VendorClass, "dhcp.opt60", 60)
		if d.ParamList != "" {
			res.Hint(client, "fingerprint", "dhcp55:"+d.ParamList, "dhcp.opt55", 60)
		}
		p.enterprise(res, client, d.Enterprise, "dhcp.opt124")
		if d.ClientIP != "" {
			res.Hint(client, "ip", d.ClientIP, "dhcp.ciaddr", 70)
		}
	}
	if msgType == layers.DHCPMsgTypeAck && d.YourIP != "" {
		res.Hint(client, "ip", d.YourIP, "dhcp.ack.yiaddr", 90)
	}
	if d.ServerID != "" && !request {
		res.Hint(analysis.AssetRef{IP: d.ServerID}, "role", "dhcp-server", "dhcp.opt54", 80)
	}

	tag := strings.ToUpper(d.MsgType)
	switch msgType {
	case layers.DHCPMsgTypeDiscover, layers.DHCPMsgTypeRequest, layers.DHCPMsgTypeInform:
		res.Txn = &analysis.Txn{Key: d.Xid + "|" + d.ClientMAC, Request: true, Global: true}
	case layers.DHCPMsgTypeOffer, layers.DHCPMsgTypeAck, layers.DHCPMsgTypeNak:
		res.Txn = &analysis.Txn{Key: d.Xid + "|" + d.ClientMAC, Global: true, Outcome: tag}
	}
	if res.Txn == nil || res.Txn.Request {
		res.Tags = []string{tag} // the flow table counts response outcomes itself
	}

	res.Info = fmt.Sprintf("%s xid=%s chaddr=%s", tag, d.Xid, d.ClientMAC)
	if d.YourIP != "" {
		res.Info += " yiaddr=" + d.YourIP
	}
	if h := firstNonEmpty(d.Hostname, d.FQDN); h != "" {
		res.Info += " host=" + h
	}
	if d.VendorClass != "" {
		res.Info += " vc=" + d.VendorClass
	}
	return res, nil
}

func (p *Parser) enterprise(res *analysis.Result, subject analysis.AssetRef, pen uint32, src string) {
	if pen == 0 || p.db == nil {
		return
	}
	res.Hint(subject, "vendor", p.db.Enterprise(pen), src, 60)
}

// fqdn decodes an FQDN option name: DNS wire format if wire, else ASCII.
func fqdn(wire bool, b []byte) string {
	if !wire {
		return strings.TrimSuffix(analysis.Text(string(b)), ".")
	}
	var labels []string
	for len(b) > 0 {
		n := int(b[0])
		if n == 0 || n > 63 || n+1 > len(b) {
			break
		}
		labels = append(labels, string(b[1:1+n]))
		b = b[1+n:]
	}
	return analysis.Text(strings.Join(labels, "."))
}

func joinBytes(b []byte) string {
	s := make([]string, len(b))
	for i, v := range b {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
