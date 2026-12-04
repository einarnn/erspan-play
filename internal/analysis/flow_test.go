package analysis

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/config"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type flowHarness struct {
	an      *Analyzer
	records []FlowRecord
	next    *Result // returned by the scripted parser for the next frame
}

type scripted struct{ h *flowHarness }

func (s scripted) Name() string            { return "x" }
func (s scripted) Transports() []Transport { return []Transport{TransportTCP, TransportUDP} }
func (s scripted) DefaultPorts() []uint16  { return []uint16{502, 53, 67} }
func (s scripted) Sniff(*Packet) int       { return 0 }
func (s scripted) Parse(*Packet) (*Result, error) {
	r := s.h.next
	s.h.next = nil
	if r == nil {
		return nil, fmt.Errorf("no result scripted")
	}
	return r, nil
}

func harness(t *testing.T, mut func(*config.Analysis)) *flowHarness {
	t.Helper()
	h := &flowHarness{}
	cfg := config.Default().Analysis
	if mut != nil {
		mut(&cfg)
	}
	an, err := NewAnalyzer([]Parser{scripted{h}}, cfg, Sinks{Flow: func(r FlowRecord) { h.records = append(h.records, r) }})
	if err != nil {
		t.Fatal(err)
	}
	h.an = an
	return h
}

func (h *flowHarness) ends() []FlowRecord {
	var out []FlowRecord
	for _, r := range h.records {
		if r.Event == "end" {
			out = append(out, r)
		}
	}
	return out
}

type seg struct {
	at       time.Duration
	fromCli  bool
	flags    string // subset of "SAFRP"
	seq      uint32
	payload  int // captured bytes
	l4len    int // on-wire length (0 = payload)
	session  uint16
	cliPort  uint16
	srvPort  uint16
}

var (
	cli = netip.MustParseAddr("10.0.0.1")
	srv = netip.MustParseAddr("10.0.0.2")
)

func (h *flowHarness) tcp(s seg) *Packet {
	if s.cliPort == 0 {
		s.cliPort = 50000
	}
	if s.srvPort == 0 {
		s.srvPort = 502
	}
	pk := &Packet{Time: t0.Add(s.at), Session: s.session, Transport: TransportTCP,
		SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2},
		SrcIP: cli, DstIP: srv, SrcPort: s.cliPort, DstPort: s.srvPort}
	if !s.fromCli {
		pk.SrcIP, pk.DstIP, pk.SrcPort, pk.DstPort = srv, cli, s.srvPort, s.cliPort
	}
	tc := &layers.TCP{Seq: s.seq}
	for _, c := range s.flags {
		switch c {
		case 'S':
			tc.SYN = true
		case 'A':
			tc.ACK = true
		case 'F':
			tc.FIN = true
		case 'R':
			tc.RST = true
		case 'P':
			tc.PSH = true
		}
	}
	pk.TCP = tc
	pk.Payload = make([]byte, s.payload)
	pk.L4Len = max(s.l4len, s.payload)
	pk.IPLen = 40 + pk.L4Len
	h.an.Process(pk)
	return pk
}

func (h *flowHarness) udp(at time.Duration, src, dst netip.AddrPort, payload int) *Packet {
	pk := &Packet{Time: t0.Add(at), Transport: TransportUDP, SrcIP: src.Addr(), DstIP: dst.Addr(),
		SrcPort: src.Port(), DstPort: dst.Port(), Payload: make([]byte, payload), L4Len: payload, IPLen: 28 + payload,
		SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	h.an.Process(pk)
	return pk
}

func TestTCPLifecycle(t *testing.T) {
	h := harness(t, nil)
	h.tcp(seg{at: 0, fromCli: true, flags: "S", seq: 100})
	h.tcp(seg{at: 1 * time.Millisecond, flags: "SA", seq: 900})
	h.tcp(seg{at: 2 * time.Millisecond, fromCli: true, flags: "A", seq: 101})
	h.tcp(seg{at: 3 * time.Millisecond, fromCli: true, flags: "PA", seq: 101, payload: 12})
	h.tcp(seg{at: 4 * time.Millisecond, flags: "PA", seq: 901, payload: 20})
	h.tcp(seg{at: 5 * time.Millisecond, fromCli: true, flags: "FA", seq: 113})
	if len(h.ends()) != 0 {
		t.Fatal("one FIN must not end the flow")
	}
	h.tcp(seg{at: 6 * time.Millisecond, flags: "FA", seq: 921})
	h.tcp(seg{at: 7 * time.Millisecond, fromCli: true, flags: "A", seq: 114}) // final ACK: absorbed
	ends := h.ends()
	if len(ends) != 1 || h.an.Flows().Len() != 1 {
		t.Fatalf("ends=%d flows=%d", len(ends), h.an.Flows().Len())
	}
	r := ends[0]
	if r.Reason != "fin" || r.Direction != "syn" || r.Client != "10.0.0.1:50000" || r.Server != "10.0.0.2:502" ||
		r.ClientPkts != 4 || r.ServerPkts != 3 || !r.Handshake || r.TCPFlags != "FSPA" ||
		r.Retransmissions != 0 || r.OutOfOrder != 0 {
		t.Fatalf("record %+v", r)
	}
	// After the grace period, the same 5-tuple is a new flow.
	h.tcp(seg{at: 7*time.Millisecond + closeGrace + time.Second, fromCli: true, flags: "PA", seq: 5000, payload: 1})
	if snap := h.an.Flows().Snapshot(0); len(snap) != 1 || snap[0].ID == r.ID || snap[0].Direction != "port" {
		t.Fatalf("new flow: %+v", snap)
	}
}

func TestNewSYNReplacesClosedFlow(t *testing.T) {
	h := harness(t, nil)
	h.tcp(seg{fromCli: true, flags: "S", seq: 1})
	h.tcp(seg{at: time.Millisecond, flags: "R", seq: 0})
	h.tcp(seg{at: 2 * time.Millisecond, fromCli: true, flags: "S", seq: 777})
	if e := h.ends(); len(e) != 1 || e[0].Reason != "rst" {
		t.Fatalf("ends %+v", e)
	}
	if snap := h.an.Flows().Snapshot(0); len(snap) != 1 || snap[0].Event != "update" || snap[0].ClientPkts != 1 {
		t.Fatalf("snapshot %+v", snap)
	}
}

func TestDirectionByPort(t *testing.T) {
	h := harness(t, nil)
	h.tcp(seg{flags: "PA", seq: 1, payload: 5}) // server speaks first, mid-stream
	if s := h.an.Flows().Snapshot(0)[0]; s.Client != "10.0.0.1:50000" || s.Direction != "port" || s.ServerPkts != 1 {
		t.Fatalf("%+v", s)
	}
	h2 := harness(t, nil)
	a, b := netip.MustParseAddrPort("10.0.0.5:47808"), netip.MustParseAddrPort("10.0.0.6:47808")
	h2.udp(0, b, a, 10)
	if s := h2.an.Flows().Snapshot(0)[0]; s.Client != b.String() || s.Direction != "first" {
		t.Fatalf("%+v", s)
	}
}

func TestRetransmissionAndReorder(t *testing.T) {
	h := harness(t, nil)
	h.tcp(seg{fromCli: true, flags: "PA", seq: 1000, payload: 100})
	h.tcp(seg{fromCli: true, flags: "PA", seq: 1000, payload: 100}) // retransmission
	h.tcp(seg{fromCli: true, flags: "PA", seq: 1300, payload: 100}) // gap: out of order
	h.tcp(seg{fromCli: true, flags: "PA", seq: 1100, payload: 100}) // the late one: before next -> counted as retrans
	h.tcp(seg{fromCli: true, flags: "A", seq: 1400})                // pure ACK: ignored
	s := h.an.Flows().Snapshot(0)[0]
	if s.Retransmissions != 2 || s.OutOfOrder != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestTruncatedSegmentsNotGaps(t *testing.T) {
	h := harness(t, nil)
	h.tcp(seg{fromCli: true, flags: "PA", seq: 0, payload: 1400, l4len: 1460})
	h.tcp(seg{fromCli: true, flags: "PA", seq: 1460, payload: 1400, l4len: 1460})
	if s := h.an.Flows().Snapshot(0)[0]; s.OutOfOrder != 0 || s.Retransmissions != 0 || s.ClientBytes != 2*1500 {
		t.Fatalf("%+v", s)
	}
}

func TestIdleTimeoutsPerTransport(t *testing.T) {
	h := harness(t, nil)
	h.tcp(seg{fromCli: true, flags: "PA", seq: 1, payload: 1})
	h.udp(0, netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.0.2:53"), 30)
	h.an.Tick(t0.Add(61 * time.Second))
	if e := h.ends(); len(e) != 1 || e[0].Transport != "udp" || e[0].Reason != "idle" {
		t.Fatalf("after 61s: %+v", e)
	}
	h.an.Tick(t0.Add(301 * time.Second))
	if e := h.ends(); len(e) != 2 || e[1].Transport != "tcp" {
		t.Fatalf("after 301s: %+v", e)
	}
	if h.an.Flows().Len() != 0 {
		t.Fatal("expired flows should be removed")
	}
}

func TestActiveTimeoutUpdates(t *testing.T) {
	h := harness(t, nil)
	for i := 0; i <= 13; i++ { // a packet every 10s for 130s
		h.tcp(seg{at: time.Duration(i) * 10 * time.Second, fromCli: true, flags: "PA", seq: uint32(i), payload: 1})
	}
	n := 0
	for _, r := range h.records {
		if r.Event == "update" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("want 2 periodic updates in 130s, got %d", n)
	}
}

func TestEviction(t *testing.T) {
	h := harness(t, func(c *config.Analysis) { c.MaxFlows = 100 })
	for i := range 101 {
		h.udp(time.Duration(i)*time.Millisecond, netip.AddrPortFrom(cli, uint16(10000+i)), netip.AddrPortFrom(srv, 53), 1)
	}
	e := h.ends()
	if len(e) != 1 || e[0].Reason != "evicted" || e[0].Client != "10.0.0.1:10000" || h.an.Flows().Evicted() != 1 || h.an.Flows().Len() != 100 {
		t.Fatalf("ends %+v len %d", e, h.an.Flows().Len())
	}
}

func TestTransactions(t *testing.T) {
	h := harness(t, nil)
	c, s := netip.MustParseAddrPort("10.0.0.1:40000"), netip.MustParseAddrPort("10.0.0.2:53")
	h.next = &Result{Confidence: 90, Txn: &Txn{Key: "1", Request: true}, Tags: []string{"q:A"}}
	h.udp(0, c, s, 30)
	h.next = &Result{Confidence: 90, Txn: &Txn{Key: "1", Outcome: "NOERROR"}}
	h.udp(5*time.Millisecond, s, c, 60)
	h.next = &Result{Confidence: 90, Txn: &Txn{Key: "2", Request: true}}
	h.udp(10*time.Millisecond, c, s, 30) // never answered
	h.next = &Result{Confidence: 90, Txn: &Txn{Key: "9"}}
	h.udp(11*time.Millisecond, s, c, 60) // orphan response
	h.an.Tick(t0.Add(40 * time.Second))  // request 2 expires as unanswered
	r := h.an.Flows().Snapshot(0)[0]
	if r.Matched != 1 || r.RTTMin != 5*time.Millisecond || r.RTTAvg != 5*time.Millisecond || r.Unanswered != 1 || r.Orphans != 1 ||
		r.Summary["q:A"] != 1 || r.Summary["NOERROR"] != 1 || r.App != "x" {
		t.Fatalf("%+v", r)
	}
}

func TestGlobalTransactions(t *testing.T) {
	h := harness(t, nil)
	h.next = &Result{Confidence: 90, Txn: &Txn{Key: "xid", Request: true, Global: true}}
	h.udp(0, netip.MustParseAddrPort("0.0.0.0:68"), netip.MustParseAddrPort("255.255.255.255:67"), 300)
	h.next = &Result{Confidence: 90, Txn: &Txn{Key: "xid", Global: true}}
	h.udp(3*time.Millisecond, netip.MustParseAddrPort("10.0.0.254:67"), netip.MustParseAddrPort("10.0.0.50:68"), 300)
	var reqFlow FlowRecord
	for _, r := range h.an.Flows().Snapshot(0) {
		if r.Client == "0.0.0.0:68" {
			reqFlow = r
		}
	}
	if reqFlow.Matched != 1 || reqFlow.RTTMax != 3*time.Millisecond {
		t.Fatalf("global txn not matched: %+v", reqFlow)
	}
}

func TestERSPANLossAttribution(t *testing.T) {
	h := harness(t, nil)
	h.an.NoteLoss(0, 7) // before the flow: not attributed
	h.tcp(seg{fromCli: true, flags: "PA", seq: 1, payload: 1})
	h.an.NoteLoss(0, 3)
	h.an.NoteLoss(1, 50) // other session
	h.an.Close()
	if e := h.ends(); len(e) != 1 || e[0].ERSPANLoss != 3 || e[0].Reason != "shutdown" {
		t.Fatalf("%+v", e)
	}
}

func TestSummaryTagCap(t *testing.T) {
	f := &Flow{}
	for i := range maxTags + 10 {
		f.tag(fmt.Sprint(i))
	}
	if len(f.tags) != maxTags+1 || f.tags[overflowTag] != 10 {
		t.Fatalf("tags %d overflow %d", len(f.tags), f.tags[overflowTag])
	}
}

func TestSnapshotOrderAndLimit(t *testing.T) {
	h := harness(t, nil)
	for i := range 5 {
		h.udp(time.Duration(i)*time.Second, netip.AddrPortFrom(cli, uint16(20000+i)), netip.AddrPortFrom(srv, 53), 1)
	}
	snap := h.an.Flows().Snapshot(2)
	if len(snap) != 2 || snap[0].Client != "10.0.0.1:20004" || snap[1].Client != "10.0.0.1:20003" {
		t.Fatalf("%+v", snap)
	}
}
