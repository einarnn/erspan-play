package receiver

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/erspan"
)

// ICMP holds ICMP/ICMPv6 type and code.
type ICMP struct {
	Type uint8 `json:"type"`
	Code uint8 `json:"code"`
}

// Record summarises one decapsulated frame.
type Record struct {
	Time      time.Time        `json:"time"`
	OuterSrc  string           `json:"outer_src"`
	OuterDst  string           `json:"outer_dst"`
	SessionID uint16           `json:"session_id"`
	Seq       uint32           `json:"seq"`
	VLAN      uint16           `json:"vlan"`
	COS       uint8            `json:"cos"`
	Truncated bool             `json:"truncated"`
	SrcMAC    string           `json:"src_mac"`
	DstMAC    string           `json:"dst_mac"`
	EtherType string           `json:"ethertype"`
	SrcIP     string           `json:"src_ip,omitempty"`
	DstIP     string           `json:"dst_ip,omitempty"`
	SrcPort   uint16           `json:"src_port,omitempty"`
	DstPort   uint16           `json:"dst_port,omitempty"`
	Protocol  string           `json:"protocol"`
	TCPFlags  string           `json:"tcp_flags,omitempty"`
	ICMP      *ICMP            `json:"icmp,omitempty"`
	Length    int              `json:"length"`
	App       *analysis.Result `json:"app,omitempty"`
}

// newRecord decodes the inner Ethernet frame. Truncated frames decode as far
// as their bytes allow. The decoded packet is returned for analysis.
func newRecord(h erspan.Header, inner []byte) (Record, gopacket.Packet) {
	r := Record{
		SessionID: h.SessionID, Seq: h.Seq, VLAN: h.VLAN, COS: h.COS, Truncated: h.Truncated,
		Length: len(inner),
	}
	p := gopacket.NewPacket(inner, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	recordFields(&r, p)
	return r, p
}

func recordFields(r *Record, p gopacket.Packet) {
	eth, ok := p.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if !ok {
		r.Protocol = "?"
		return
	}
	r.SrcMAC, r.DstMAC = eth.SrcMAC.String(), eth.DstMAC.String()
	et := eth.EthernetType
	for _, l := range p.Layers() {
		if q, ok := l.(*layers.Dot1Q); ok {
			et = q.Type
		}
	}
	r.EtherType = fmt.Sprintf("0x%04x", uint16(et))
	r.Protocol = r.EtherType

	for _, l := range p.Layers() {
		switch v := l.(type) {
		case *layers.ARP:
			r.Protocol = "ARP"
			r.SrcIP, r.DstIP = ipString(v.SourceProtAddress), ipString(v.DstProtAddress)
		case *layers.IPv4:
			r.Protocol = ipProto(v.Protocol)
			r.SrcIP, r.DstIP = v.SrcIP.String(), v.DstIP.String()
		case *layers.IPv6:
			if r.SrcIP == "" { // outermost IPv6 only (ignore tunnelled)
				r.Protocol = ipProto(v.NextHeader)
				r.SrcIP, r.DstIP = v.SrcIP.String(), v.DstIP.String()
			}
		case *layers.TCP:
			r.Protocol, r.SrcPort, r.DstPort, r.TCPFlags = "TCP", uint16(v.SrcPort), uint16(v.DstPort), tcpFlags(v)
			return
		case *layers.UDP:
			r.Protocol, r.SrcPort, r.DstPort = "UDP", uint16(v.SrcPort), uint16(v.DstPort)
			return
		case *layers.SCTP:
			r.Protocol, r.SrcPort, r.DstPort = "SCTP", uint16(v.SrcPort), uint16(v.DstPort)
			return
		case *layers.ICMPv4:
			r.Protocol, r.ICMP = "ICMP", &ICMP{Type: v.TypeCode.Type(), Code: v.TypeCode.Code()}
			return
		case *layers.ICMPv6:
			r.Protocol, r.ICMP = "ICMPv6", &ICMP{Type: v.TypeCode.Type(), Code: v.TypeCode.Code()}
			return
		}
	}
}

func ipProto(p layers.IPProtocol) string {
	switch p {
	case layers.IPProtocolTCP:
		return "TCP"
	case layers.IPProtocolUDP:
		return "UDP"
	case layers.IPProtocolICMPv4:
		return "ICMP"
	case layers.IPProtocolICMPv6:
		return "ICMPv6"
	}
	return "ip/" + strconv.Itoa(int(p))
}

func ipString(b []byte) string {
	if len(b) != 4 && len(b) != 16 {
		return ""
	}
	return net.IP(b).String()
}

func tcpFlags(t *layers.TCP) string {
	var b []byte
	for _, f := range []struct {
		set bool
		c   byte
	}{{t.FIN, 'F'}, {t.SYN, 'S'}, {t.RST, 'R'}, {t.PSH, 'P'}, {t.ACK, 'A'}, {t.URG, 'U'}, {t.ECE, 'E'}, {t.CWR, 'C'}} {
		if f.set {
			b = append(b, f.c)
		}
	}
	return string(b)
}

// Field renders one column (see config.AllColumns) for display.
func (r Record) Field(col string) string {
	port := func(p uint16) string {
		if p == 0 {
			return ""
		}
		return strconv.Itoa(int(p))
	}
	switch col {
	case "time":
		return r.Time.Format("15:04:05.000000")
	case "outer_src":
		return r.OuterSrc
	case "outer_dst":
		return r.OuterDst
	case "session_id":
		return strconv.Itoa(int(r.SessionID))
	case "seq":
		return strconv.FormatUint(uint64(r.Seq), 10)
	case "vlan":
		return strconv.Itoa(int(r.VLAN))
	case "cos":
		return strconv.Itoa(int(r.COS))
	case "truncated":
		if r.Truncated {
			return "T"
		}
		return ""
	case "src_mac":
		return r.SrcMAC
	case "dst_mac":
		return r.DstMAC
	case "ethertype":
		return r.EtherType
	case "src_ip":
		return r.SrcIP
	case "dst_ip":
		return r.DstIP
	case "src_port":
		return port(r.SrcPort)
	case "dst_port":
		return port(r.DstPort)
	case "protocol":
		return r.Protocol
	case "tcp_flags":
		return r.TCPFlags
	case "icmp":
		if r.ICMP == nil {
			return ""
		}
		return fmt.Sprintf("%d/%d", r.ICMP.Type, r.ICMP.Code)
	case "length":
		return strconv.Itoa(r.Length)
	case "app":
		if r.App == nil {
			return ""
		}
		if r.App.Partial {
			return r.App.Protocol + "*"
		}
		return r.App.Protocol
	case "info":
		if r.App == nil {
			return ""
		}
		return r.App.Info
	}
	return ""
}
