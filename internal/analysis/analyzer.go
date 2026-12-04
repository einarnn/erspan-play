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
	reg   *Registry
	flows *FlowTable
	opts  Options
}

// Sinks receive analysis output. Callbacks run with internal locks held and
// must not call back into the Analyzer.
type Sinks struct {
	Flow func(FlowRecord)
}

// NewAnalyzer builds an analyzer over parsers according to cfg.
func NewAnalyzer(parsers []Parser, cfg config.Analysis, sinks Sinks) (*Analyzer, error) {
	ports := map[string][]uint16{}
	for name, ps := range cfg.Ports {
		ports[name] = []uint16{}
		for _, p := range ps {
			ports[name] = append(ports[name], uint16(p))
		}
	}
	reg, err := NewRegistry(parsers, ports, cfg.Sniff)
	if err != nil {
		return nil, err
	}
	ft := NewFlowTable(FlowConfig{TCPIdle: cfg.TCPIdle, UDPIdle: cfg.UDPIdle, ActiveTimeout: cfg.ActiveTimeout, MaxFlows: cfg.MaxFlows}, sinks.Flow)
	return &Analyzer{reg: reg, flows: ft, opts: Options{PII: cfg.PII, Values: cfg.Values}}, nil
}

// Registry exposes the parser registry (names, stats).
func (a *Analyzer) Registry() *Registry { return a.reg }

// Flows exposes the flow table (snapshots, counters).
func (a *Analyzer) Flows() *FlowTable { return a.flows }

// Process analyses one decapsulated frame: flow bookkeeping, parsing, and
// transaction matching, atomically with respect to Tick/Snapshot.
func (a *Analyzer) Process(pk *Packet) *Result {
	pk.Opts = a.opts
	a.flows.mu.Lock()
	defer a.flows.mu.Unlock()
	a.flows.advance(pk.Time)
	if pk.Transport == TransportTCP || pk.Transport == TransportUDP {
		a.flows.lookup(pk)
	}
	res := a.reg.Analyze(pk)
	a.flows.observe(pk, res)
	return res
}

// NoteLoss attributes ERSPAN sequence loss to flows active in the session.
func (a *Analyzer) NoteLoss(session uint16, n uint64) { a.flows.NoteLoss(session, n) }

// Tick advances flow ageing on the wall clock (live capture).
func (a *Analyzer) Tick(now time.Time) { a.flows.Tick(now) }

// Close ends all flows, emitting their final records.
func (a *Analyzer) Close() { a.flows.Flush() }

// NewPacket builds the parser context from a decoded inner frame. vlan is
// the ERSPAN header VLAN (0 if none); the frame's own tag is used otherwise.
func NewPacket(gp gopacket.Packet, ts time.Time, session, vlan uint16, truncated bool) *Packet {
	pk := &Packet{Time: ts, Session: session, VLAN: vlan, Truncated: truncated, Pkt: gp}
	isIP := false
	ipPayload := -1 // IP payload length per header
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
			pk.IPLen, ipPayload = int(v.Length), int(v.Length)-int(v.IHL)*4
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
			pk.IPLen, ipPayload = int(v.Length)+40, int(v.Length)
		case *layers.IPv6Fragment:
			if v.MoreFragments {
				pk.Truncated = true
			}
		case *layers.TCP:
			pk.Transport, pk.TCP, pk.Payload = TransportTCP, v, v.Payload
			pk.SrcPort, pk.DstPort = uint16(v.SrcPort), uint16(v.DstPort)
			pk.L4Len = max(len(v.Payload), ipPayload-int(v.DataOffset)*4)
			return pk
		case *layers.UDP:
			pk.Transport, pk.Payload = TransportUDP, v.Payload
			pk.SrcPort, pk.DstPort = uint16(v.SrcPort), uint16(v.DstPort)
			pk.L4Len = max(len(v.Payload), int(v.Length)-8)
			return pk
		}
	}
	if !isIP && pk.SrcMAC != nil {
		pk.Transport = TransportL2
	}
	return pk
}
