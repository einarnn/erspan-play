package analysis

import (
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/config"
)

// Analyzer is the receiver's single entry point into protocol analysis.
type Analyzer struct {
	reg  *Registry
	opts Options
}

// NewAnalyzer builds an analyzer over parsers according to cfg.
func NewAnalyzer(parsers []Parser, cfg config.Analysis) (*Analyzer, error) {
	ports := map[string][]uint16{}
	for name, ps := range cfg.Ports {
		for _, p := range ps {
			ports[name] = append(ports[name], uint16(p))
		}
		if len(ps) == 0 {
			ports[name] = []uint16{}
		}
	}
	reg, err := NewRegistry(parsers, ports, cfg.Sniff)
	if err != nil {
		return nil, err
	}
	return &Analyzer{reg: reg, opts: Options{PII: cfg.PII, Values: cfg.Values}}, nil
}

// Registry exposes the parser registry (names, stats).
func (a *Analyzer) Registry() *Registry { return a.reg }

// Process analyses one decapsulated frame.
func (a *Analyzer) Process(pk *Packet) *Result {
	pk.Opts = a.opts
	return a.reg.Analyze(pk)
}

// NewPacket builds the parser context from a decoded inner frame. vlan is
// the ERSPAN header VLAN (0 if none); the frame's own tag is used otherwise.
func NewPacket(gp gopacket.Packet, ts time.Time, session, vlan uint16, truncated bool) *Packet {
	pk := &Packet{Time: ts, Session: session, VLAN: vlan, Truncated: truncated, Pkt: gp}
	isIP := false
	for _, l := range gp.Layers() {
		switch v := l.(type) {
		case *layers.Ethernet:
			pk.SrcMAC, pk.DstMAC, pk.EtherType, pk.L2Payload = v.SrcMAC, v.DstMAC, v.EthernetType, v.Payload
		case *layers.Dot1Q:
			pk.EtherType, pk.L2Payload = v.Type, v.Payload
			if pk.VLAN == 0 {
				pk.VLAN = v.VLANIdentifier
			}
		case *layers.LLC:
			pk.LLC, pk.L2Payload = v, v.Payload
		case *layers.SNAP:
			pk.SNAP, pk.L2Payload = v, v.Payload
		case *layers.IPv4:
			if isIP {
				continue // tunnelled; keep the outermost
			}
			isIP = true
			pk.SrcIP, _ = netip.AddrFromSlice(v.SrcIP.To4())
			pk.DstIP, _ = netip.AddrFromSlice(v.DstIP.To4())
			if v.Flags&layers.IPv4MoreFragments != 0 {
				pk.Truncated = true // only the first fragment carries L4; the rest is elsewhere
			}
		case *layers.IPv6:
			if isIP {
				continue
			}
			isIP = true
			pk.SrcIP, _ = netip.AddrFromSlice(v.SrcIP)
			pk.DstIP, _ = netip.AddrFromSlice(v.DstIP)
		case *layers.IPv6Fragment:
			if v.MoreFragments {
				pk.Truncated = true
			}
		case *layers.TCP:
			pk.Transport, pk.TCP, pk.Payload = TransportTCP, v, v.Payload
			pk.SrcPort, pk.DstPort = uint16(v.SrcPort), uint16(v.DstPort)
			return pk
		case *layers.UDP:
			pk.Transport, pk.Payload = TransportUDP, v.Payload
			pk.SrcPort, pk.DstPort = uint16(v.SrcPort), uint16(v.DstPort)
			return pk
		}
	}
	if !isIP && pk.SrcMAC != nil {
		pk.Transport = TransportL2
	}
	return pk
}
