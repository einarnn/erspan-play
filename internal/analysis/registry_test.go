package analysis

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/config"
	"erspan-generator/internal/testutil"
)

// fake is a scriptable parser.
type fake struct {
	name   string
	tr     []Transport
	ports  []uint16
	sniff  int
	conf   int   // confidence returned by Parse
	err    error // returned by Parse
	panics bool
	calls  int
}

func (f *fake) Name() string            { return f.name }
func (f *fake) Transports() []Transport { return f.tr }
func (f *fake) DefaultPorts() []uint16  { return f.ports }
func (f *fake) Sniff(*Packet) int       { return f.sniff }
func (f *fake) Parse(*Packet) (*Result, error) {
	f.calls++
	if f.panics {
		panic("boom")
	}
	if f.err != nil {
		return nil, f.err
	}
	return &Result{Confidence: f.conf, Info: f.name}, nil
}

func udp(dst uint16) *Packet {
	return &Packet{Transport: TransportUDP, SrcPort: 40000, DstPort: dst, Payload: []byte{1}}
}

func reg(t *testing.T, ports map[string][]uint16, sniff bool, ps ...Parser) *Registry {
	t.Helper()
	r, err := NewRegistry(ps, ports, sniff)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPortMatchBeatsSniff(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportUDP}, ports: []uint16{53}, conf: 90}
	b := &fake{name: "b", tr: []Transport{TransportUDP}, sniff: 100, conf: 90}
	r := reg(t, nil, true, b, a)
	if res := r.Analyze(udp(53)); res == nil || res.Protocol != "a" {
		t.Fatalf("got %+v", res)
	}
	if b.calls != 0 {
		t.Fatal("sniffed parser should not run when the port match succeeds")
	}
}

func TestFailoverOrder(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportUDP}, ports: []uint16{53}, err: errors.New("nope")}
	low := &fake{name: "low", tr: []Transport{TransportUDP}, sniff: 60, conf: 90}
	high := &fake{name: "high", tr: []Transport{TransportUDP}, sniff: 95, conf: 30} // accepted only at >= 50
	none := &fake{name: "none", tr: []Transport{TransportUDP}, sniff: 10, conf: 90}
	r := reg(t, nil, true, a, low, high, none)
	res := r.Analyze(udp(53))
	if res == nil || res.Protocol != "low" {
		t.Fatalf("got %+v", res)
	}
	if a.calls != 1 || high.calls != 1 || low.calls != 1 || none.calls != 0 {
		t.Fatalf("calls a=%d high=%d low=%d none=%d", a.calls, high.calls, low.calls, none.calls)
	}
	st := r.Stats()
	if st["a"].Failures != 1 || st["high"].Failures != 1 || st["low"].Successes != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestSniffDisabled(t *testing.T) {
	b := &fake{name: "b", tr: []Transport{TransportUDP}, sniff: 100, conf: 90}
	if res := reg(t, nil, false, b).Analyze(udp(9999)); res != nil {
		t.Fatalf("sniffing disabled, got %+v", res)
	}
	// L2 parsers are always tried by signature.
	l2 := &fake{name: "l2", tr: []Transport{TransportL2}, sniff: 100, conf: 90}
	if res := reg(t, nil, false, l2).Analyze(&Packet{Transport: TransportL2}); res == nil {
		t.Fatal("L2 parser should run with sniffing disabled")
	}
}

func TestPortOverride(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportTCP}, ports: []uint16{104}, conf: 90}
	r := reg(t, map[string][]uint16{"a": {4242}}, false, a)
	pk := &Packet{Transport: TransportTCP, SrcPort: 50000, DstPort: 104, Payload: []byte{1}}
	if r.Analyze(pk) != nil {
		t.Fatal("default port should be replaced by override")
	}
	pk.DstPort = 4242
	if r.Analyze(pk) == nil {
		t.Fatal("override port should match")
	}
	if _, err := NewRegistry([]Parser{a}, map[string][]uint16{"bogus": {1}}, true); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Fatalf("unknown protocol in ports: %v", err)
	}
	if _, err := NewRegistry([]Parser{a, a}, nil, true); err == nil {
		t.Fatal("duplicate parser should error")
	}
}

func TestStickyAndRedetect(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportTCP}, sniff: 70, conf: 85}
	b := &fake{name: "b", tr: []Transport{TransportTCP}, sniff: 60, conf: 85}
	r := reg(t, nil, true, a, b)
	fl := &Flow{clientIP: netip.MustParseAddr("10.0.0.1"), clientPort: 50000}
	pk := func() *Packet {
		return &Packet{Transport: TransportTCP, SrcIP: netip.MustParseAddr("10.0.0.1"), SrcPort: 50000, DstPort: 7000, Payload: []byte{1}, Flow: fl}
	}
	if res := r.Analyze(pk()); res.Protocol != "a" || fl.Protocol != "a" {
		t.Fatalf("first: %+v flow=%q", res, fl.Protocol)
	}
	// a starts failing: b takes over packets, but a stays sticky until 5 failures.
	a.err = errors.New("fail")
	for i := 1; i <= maxStickyFails; i++ {
		res := r.Analyze(pk())
		if res == nil || res.Protocol != "b" {
			t.Fatalf("failover %d: %+v", i, res)
		}
		if i < maxStickyFails && fl.Protocol != "a" {
			t.Fatalf("stickiness lost early at %d", i)
		}
	}
	// Sticky cleared after max failures and b (conf 85) became sticky.
	if fl.Protocol != "b" {
		t.Fatalf("after re-detect flow protocol %q", fl.Protocol)
	}
}

func TestLowConfidenceNotSticky(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportUDP}, sniff: 70, conf: 60}
	fl := &Flow{}
	pk := udp(9999)
	pk.Flow = fl
	if res := reg(t, nil, true, a).Analyze(pk); res == nil || fl.Protocol != "" {
		t.Fatalf("res=%+v sticky=%q", res, fl.Protocol)
	}
}

func TestPanicContained(t *testing.T) {
	bad := &fake{name: "bad", tr: []Transport{TransportUDP}, ports: []uint16{53}, panics: true}
	good := &fake{name: "good", tr: []Transport{TransportUDP}, sniff: 90, conf: 90}
	r := reg(t, nil, true, bad, good)
	if res := r.Analyze(udp(53)); res == nil || res.Protocol != "good" {
		t.Fatalf("got %+v", res)
	}
	if r.Stats()["bad"].Failures != 1 {
		t.Fatal("panic should count as failure")
	}
}

func TestEmptyPayloadSkipped(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportTCP}, ports: []uint16{80}, conf: 90}
	if reg(t, nil, true, a).Analyze(&Packet{Transport: TransportTCP, DstPort: 80}) != nil || a.calls != 0 {
		t.Fatal("pure ACKs must not be parsed")
	}
}

func TestTruncatedMarksPartial(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportUDP}, ports: []uint16{53}, conf: 90}
	pk := udp(53)
	pk.Truncated = true
	if res := reg(t, nil, true, a).Analyze(pk); res == nil || !res.Partial {
		t.Fatalf("got %+v", res)
	}
}

func TestAnalyzerFromConfig(t *testing.T) {
	a := &fake{name: "a", tr: []Transport{TransportUDP}, ports: []uint16{53}, conf: 90}
	cfg := config.Default().Analysis
	cfg.Ports = map[string][]int{"a": {5353}}
	cfg.PII = true
	an, err := NewAnalyzer([]Parser{a}, cfg, Sinks{})
	if err != nil {
		t.Fatal(err)
	}
	pk := udp(5353)
	if an.Process(pk) == nil || !pk.Opts.PII {
		t.Fatal("analyzer should apply port overrides and options")
	}
	cfg.Ports = map[string][]int{"a": {}} // explicit empty list disables port matching
	cfg.Sniff = false
	an, _ = NewAnalyzer([]Parser{a}, cfg, Sinks{})
	if an.Process(udp(53)) != nil {
		t.Fatal("empty override should disable default ports")
	}
}

func decode(b []byte) gopacket.Packet {
	return gopacket.NewPacket(b, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
}

func TestNewPacket(t *testing.T) {
	ts := time.Now()
	udpFrame := testutil.Frame{VLAN: 30, SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 68, DstPort: 67, PayloadLen: 12}.Build(t)
	pk := NewPacket(decode(udpFrame), ts, 5, 0, false)
	if pk.Transport != TransportUDP || pk.SrcPort != 68 || pk.DstPort != 67 || len(pk.Payload) != 12 ||
		pk.VLAN != 30 || pk.SrcIP.String() != "10.0.0.1" || pk.SrcMAC.String() != testutil.MACA.String() || pk.Session != 5 {
		t.Fatalf("udp: %+v", pk)
	}
	// ERSPAN VLAN wins over the frame's tag.
	if pk := NewPacket(decode(udpFrame), ts, 5, 99, false); pk.VLAN != 99 {
		t.Fatalf("vlan %d", pk.VLAN)
	}
	tcpFrame := testutil.Frame{SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2"), Proto: "tcp", SrcPort: 1, DstPort: 104, PayloadLen: 3}.Build(t)
	if pk := NewPacket(decode(tcpFrame), ts, 0, 0, true); pk.Transport != TransportTCP || pk.TCP == nil || len(pk.Payload) != 3 || !pk.Truncated || !pk.SrcIP.Is6() {
		t.Fatalf("tcp: %+v", pk)
	}
	// Non-IP frame (ARP) is L2.
	if pk := NewPacket(decode(testutil.Frame{}.Build(t)), ts, 0, 0, false); pk.Transport != TransportL2 || pk.EtherType != layers.EthernetTypeARP {
		t.Fatalf("arp: %+v", pk)
	}
	// ICMP: IP without TCP/UDP is not analysed.
	icmp := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "icmp"}.Build(t)
	if pk := NewPacket(decode(icmp), ts, 0, 0, false); pk.Transport != 0 {
		t.Fatalf("icmp transport %v", pk.Transport)
	}
	// 802.3 + LLC + SNAP (CDP-style) exposes the SNAP payload.
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: testutil.MACA, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC, Length: 13},
		&layers.LLC{DSAP: 0xaa, SSAP: 0xaa, Control: 3},
		&layers.SNAP{OrganizationalCode: []byte{0, 0, 0x0c}, Type: 0x2000},
		gopacket.Payload([]byte{2, 0xb4, 0, 0, 0}))
	pk = NewPacket(decode(buf.Bytes()), ts, 0, 0, false)
	if pk.Transport != TransportL2 || pk.LLC == nil || pk.SNAP == nil || pk.SNAP.Type != 0x2000 || len(pk.L2Payload) < 5 || pk.L2Payload[0] != 2 {
		t.Fatalf("snap: llc=%v snap=%+v payload=%x", pk.LLC, pk.SNAP, pk.L2Payload)
	}
}

func TestFlowState(t *testing.T) {
	f := &Flow{}
	n := 0
	init := func() any { n++; return &n }
	if f.State("x", init) != f.State("x", init) || n != 1 {
		t.Fatal("state should be created once and reused")
	}
}
