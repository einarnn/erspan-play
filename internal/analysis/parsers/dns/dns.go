// Package dns decodes DNS, mDNS and LLMNR (UDP, and DNS over TCP per
// segment). Unicast queries reveal what a device talks to; mDNS and LLMNR
// answers are announcements by the device about itself.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
)

type Parser struct{}

func New() *Parser { return &Parser{} }

func (*Parser) Name() string { return "dns" }
func (*Parser) Transports() []analysis.Transport {
	return []analysis.Transport{analysis.TransportUDP, analysis.TransportTCP}
}
func (*Parser) DefaultPorts() []uint16 { return []uint16{53, 5353, 5355} }

const maxRecords = 16 // answers kept in Detail

func variant(pk *analysis.Packet) string {
	switch {
	case pk.SrcPort == 5353 || pk.DstPort == 5353:
		return "mdns"
	case pk.SrcPort == 5355 || pk.DstPort == 5355:
		return "llmnr"
	}
	return "dns"
}

func knownPort(pk *analysis.Packet) bool {
	for _, p := range []uint16{pk.SrcPort, pk.DstPort} {
		if p == 53 || p == 5353 || p == 5355 {
			return true
		}
	}
	return false
}

// message returns the DNS message in the payload, stripping the TCP length
// prefix when present (only segments that start a message are decodable).
func message(pk *analysis.Packet) []byte {
	b := pk.Payload
	if pk.Transport == analysis.TransportTCP {
		if len(b) < 2 || int(binary.BigEndian.Uint16(b)) < len(b)-2 {
			return nil
		}
		b = b[2:]
	}
	return b
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	if plausible(message(pk)) {
		return 60
	}
	return 0
}

// plausible checks the header and the first question name cheaply.
func plausible(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	opcode := b[2] >> 3 & 0xf
	if (opcode != 0 && opcode != 2 && opcode != 4 && opcode != 5) || b[3]&0x40 != 0 { // Z bit must be zero
		return false
	}
	qd, an := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:])
	ns, ar := binary.BigEndian.Uint16(b[8:]), binary.BigEndian.Uint16(b[10:])
	if qd > 8 || an > 64 || ns > 64 || ar > 64 || qd+an == 0 {
		return false
	}
	if qd == 0 {
		return true // mDNS announcement; the record parse decides
	}
	for off := 12; off < len(b); {
		n := int(b[off])
		switch {
		case n == 0:
			return off+5 <= len(b) // type and class follow
		case n > 63:
			return false
		}
		off += 1 + n
	}
	return false
}

// Detail is the per-packet DNS summary.
type Detail struct {
	Variant   string   `json:"variant"` // dns, mdns, llmnr
	ID        uint16   `json:"id"`
	Response  bool     `json:"response"`
	RCode     string   `json:"rcode,omitempty"`
	Questions []string `json:"questions,omitempty"` // "TYPE name"
	Answers   []string `json:"answers,omitempty"`   // "name TYPE data", answers then additionals
}

func (*Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	b := message(pk)
	if !plausible(b) {
		return nil, errors.New("dns: implausible header")
	}
	m := &layers.DNS{}
	if err := m.DecodeFromBytes(b, gopacket.NilDecodeFeedback); err != nil {
		// A truncated frame still yields the sections decoded so far.
		if !pk.Incomplete() || len(m.Questions)+len(m.Answers) == 0 {
			return nil, fmt.Errorf("dns: %w", err)
		}
	}
	d := &Detail{Variant: variant(pk), ID: m.ID, Response: m.QR}
	conf := 60
	if knownPort(pk) {
		conf = 90
	}
	res := &analysis.Result{Confidence: conf, Detail: d}
	for _, q := range m.Questions {
		d.Questions = append(d.Questions, q.Type.String()+" "+name(q.Name))
	}
	records := append(append([]layers.DNSResourceRecord(nil), m.Answers...), m.Additionals...)
	for _, rr := range records {
		if len(d.Answers) < maxRecords && rr.Type != layers.DNSTypeOPT {
			d.Answers = append(d.Answers, name(rr.Name)+" "+rr.Type.String()+" "+rdata(rr))
		}
	}

	me := pk.Sender()
	switch {
	case !m.QR && d.Variant == "dns":
		for _, q := range m.Questions {
			if n := name(q.Name); !reverse(n) {
				res.Hint(me, "domain", n, "dns.query", 30)
			}
		}
	case m.QR && d.Variant == "dns" && pk.SrcPort == 53:
		res.Hint(me, "role", "dns-server", "dns.response", 70)
	case m.QR: // mDNS / LLMNR: the responder describes itself
		announce(res, me, d.Variant, records)
	}

	if m.QR {
		d.RCode = rcode(m.ResponseCode)
	}
	if d.Variant == "dns" {
		key := fmt.Sprint(m.ID)
		if m.QR {
			res.Txn = &analysis.Txn{Key: key, Outcome: d.RCode}
		} else {
			res.Txn = &analysis.Txn{Key: key, Request: true}
		}
	}
	if !m.QR {
		for _, q := range m.Questions {
			res.Tags = append(res.Tags, "q:"+q.Type.String())
		}
	}

	kind := "query"
	if m.QR {
		kind = "response " + d.RCode
	}
	res.Info = d.Variant + " " + kind
	if len(d.Questions) > 0 {
		res.Info += " " + d.Questions[0]
	}
	if m.QR && len(d.Answers) > 0 {
		res.Info += fmt.Sprintf(" → %s (%d records)", d.Answers[0], len(records))
	}
	return res, nil
}

// txtKeys maps mDNS TXT keys (lower-cased) to hint fields.
var txtKeys = map[string]string{
	"model": "model", "md": "model", "ty": "model", "usb_mdl": "model", "mdl": "model",
	"usb_mfg": "vendor", "manufacturer": "vendor", "mfg": "vendor",
	"fn": "device_name",
}

func announce(res *analysis.Result, me analysis.AssetRef, v string, records []layers.DNSResourceRecord) {
	for _, rr := range records {
		owner := name(rr.Name)
		switch rr.Type {
		case layers.DNSTypeA, layers.DNSTypeAAAA:
			if a, ok := netip.AddrFromSlice(rr.IP); ok {
				res.Hint(me, "hostname", host(owner), v+".a", 80)
				res.Hint(me, "ip", a.Unmap().String(), v+".a", 80)
			}
		case layers.DNSTypePTR:
			target := name(rr.PTR)
			switch {
			case reverse(owner):
				res.Hint(me, "hostname", host(target), v+".ptr", 70)
			case owner == "_services._dns-sd._udp.local":
				res.Hint(me, "service", strings.TrimSuffix(target, ".local"), v+".ptr", 80)
			case strings.HasPrefix(owner, "_"):
				svc := strings.TrimSuffix(owner, ".local")
				res.Hint(me, "service", svc, v+".ptr", 80)
				if inst, ok := strings.CutSuffix(target, "."+owner); ok && !strings.HasPrefix(svc, "_sub.") {
					res.Hint(me, "device_name", inst, v+".ptr", 60)
				}
			}
		case layers.DNSTypeSRV:
			res.Hint(me, "hostname", host(name(rr.SRV.Name)), v+".srv", 70)
		case layers.DNSTypeTXT:
			for _, t := range rr.TXTs {
				k, val, ok := strings.Cut(string(t), "=")
				if f := txtKeys[strings.ToLower(k)]; ok && f != "" {
					res.Hint(me, f, val, v+".txt."+strings.ToLower(k), 80)
				}
			}
		}
	}
}

func name(b []byte) string { return analysis.Text(strings.TrimSuffix(string(b), ".")) }

// host strips the mDNS ".local" domain from a host name.
func host(n string) string { return strings.TrimSuffix(n, ".local") }

func reverse(n string) bool {
	n = strings.ToLower(n)
	return strings.HasSuffix(n, ".in-addr.arpa") || strings.HasSuffix(n, ".ip6.arpa")
}

func rdata(rr layers.DNSResourceRecord) string {
	switch rr.Type {
	case layers.DNSTypeA, layers.DNSTypeAAAA:
		if a, ok := netip.AddrFromSlice(rr.IP); ok {
			return a.Unmap().String()
		}
	case layers.DNSTypeCNAME:
		return name(rr.CNAME)
	case layers.DNSTypePTR:
		return name(rr.PTR)
	case layers.DNSTypeNS:
		return name(rr.NS)
	case layers.DNSTypeMX:
		return name(rr.MX.Name)
	case layers.DNSTypeSRV:
		return fmt.Sprintf("%s:%d", name(rr.SRV.Name), rr.SRV.Port)
	case layers.DNSTypeTXT:
		var s []string
		for _, t := range rr.TXTs {
			s = append(s, analysis.Text(string(t)))
		}
		return strings.Join(s, " ")
	}
	return fmt.Sprintf("(%d bytes)", len(rr.Data))
}

func rcode(c layers.DNSResponseCode) string {
	if n := [...]string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}; int(c) < len(n) {
		return n[c]
	}
	return fmt.Sprintf("RCODE%d", c)
}
