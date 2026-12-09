package receiver

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/config"
	"erspan-generator/internal/erspan"
	"erspan-generator/internal/testutil"
)

var (
	v4a, v4b = net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")
	v6a, v6b = net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")
)

func gre(h erspan.Header, inner []byte) []byte {
	b := make([]byte, erspan.Overhead+len(inner))
	h.Put(b)
	copy(b[erspan.Overhead:], inner)
	return b
}

// run feeds a pcap file through a receiver and returns records and stats.
func run(t *testing.T, path string, mut func(*config.Recv)) ([]Record, Stats) {
	t.Helper()
	return runWith(t, path, mut, nil)
}

// runWith is run that also hands the finished receiver to after.
func runWith(t *testing.T, path string, mut func(*config.Recv), after func(*Receiver)) ([]Record, Stats) {
	t.Helper()
	c := config.Default().Recv
	c.ReadFile = path
	if mut != nil {
		mut(&c)
	}
	var recs []Record
	r, err := Open(c, config.Default().Analysis, Sinks{Record: func(rec Record) { recs = append(recs, rec) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if after != nil {
		after(r)
	}
	return recs, r.Stats()
}

func writePcap(t *testing.T, frames ...[]byte) string {
	path := filepath.Join(t.TempDir(), "in.pcap")
	testutil.WritePcap(t, path, frames...)
	return path
}

func TestRecordExtraction(t *testing.T) {
	cases := []struct {
		f    testutil.Frame
		want Record
	}{
		{testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "tcp", SrcPort: 1234, DstPort: 80, TCPSyn: true, TCPAck: true},
			Record{Protocol: "TCP", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1234, DstPort: 80, TCPFlags: "SA", EtherType: "0x0800"}},
		{testutil.Frame{VLAN: 7, SrcIP: v6a, DstIP: v6b, Proto: "udp", SrcPort: 5353, DstPort: 53},
			Record{Protocol: "UDP", SrcIP: "2001:db8::1", DstIP: "2001:db8::2", SrcPort: 5353, DstPort: 53, EtherType: "0x86dd"}},
		{testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "icmp"},
			Record{Protocol: "ICMP", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", ICMP: &ICMP{8, 0}, EtherType: "0x0800"}},
		{testutil.Frame{SrcIP: v6a, DstIP: v6b, Proto: "icmp"},
			Record{Protocol: "ICMPv6", SrcIP: "2001:db8::1", DstIP: "2001:db8::2", ICMP: &ICMP{128, 0}, EtherType: "0x86dd"}},
		{testutil.Frame{}, Record{Protocol: "ARP", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", EtherType: "0x0806"}},
	}
	for i, c := range cases {
		got, _ := newRecord(erspan.Header{}, c.f.Build(t))
		w := c.want
		if got.Protocol != w.Protocol || got.SrcIP != w.SrcIP || got.DstIP != w.DstIP || got.SrcPort != w.SrcPort ||
			got.DstPort != w.DstPort || got.TCPFlags != w.TCPFlags || got.EtherType != w.EtherType ||
			(w.ICMP != nil && (got.ICMP == nil || *got.ICMP != *w.ICMP)) ||
			got.SrcMAC != "02:00:00:00:00:0a" || got.DstMAC != "02:00:00:00:00:0b" {
			t.Errorf("case %d: got %+v want %+v", i, got, w)
		}
	}
	// Truncated mid-header frames decode as far as possible without panicking.
	full := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "tcp", SrcPort: 1, DstPort: 2}.Build(t)
	for n := 0; n < len(full); n++ {
		_, _ = newRecord(erspan.Header{}, full[:n])
	}
}

func TestFieldRendering(t *testing.T) {
	r := Record{SrcPort: 0, DstPort: 443, Truncated: true, ICMP: &ICMP{3, 1}, Time: time.Date(2026, 1, 1, 12, 34, 56, 789_000_000, time.UTC)}
	for col, want := range map[string]string{"src_port": "", "dst_port": "443", "truncated": "T", "icmp": "3/1", "time": "12:34:56.789000"} {
		if got := r.Field(col); got != want {
			t.Errorf("%s: got %q want %q", col, got, want)
		}
	}
	for _, c := range config.AllColumns {
		_ = r.Field(c)
	}
}

func TestEndToEndOffline(t *testing.T) {
	inner := []testutil.Frame{
		{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1000, DstPort: 53},
		{VLAN: 42, PCP: 5, SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "tcp", SrcPort: 2000, DstPort: 443, TCPSyn: true},
		{},
	}
	for _, outer := range [][2]net.IP{{v4a, v4b}, {v6a, v6b}} {
		var frames, inners [][]byte
		for i, f := range inner {
			b := f.Build(t)
			inners = append(inners, b)
			frames = append(frames, testutil.WrapOuter(t, outer[0], outer[1], gre(erspan.HeaderFor(b, uint32(i), 9, 0, false), b)))
		}
		out := filepath.Join(t.TempDir(), "inner.pcap")
		recs, st := run(t, writePcap(t, frames...), func(c *config.Recv) { c.WriteFile = out })
		if st.Received != 3 || st.Decoded != 3 || st.Written != 3 || st.SeqLost != 0 {
			t.Fatalf("%v stats: %+v", outer[0], st)
		}
		if recs[1].VLAN != 42 || recs[1].COS != 5 || recs[1].DstPort != 443 || recs[1].SessionID != 9 || recs[1].Seq != 1 ||
			recs[0].OuterSrc != outer[0].String() || recs[0].OuterDst != outer[1].String() || recs[2].Protocol != "ARP" {
			t.Errorf("%v records: %+v", outer[0], recs)
		}
		// Written pcap contains the inner frames byte-for-byte.
		f, _ := os.Open(out)
		pr, err := pcapgo.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		for i := range inners {
			data, _, err := pr.ReadPacketData()
			if err != nil || !bytes.Equal(data, inners[i]) {
				t.Errorf("written frame %d mismatch (%v)", i, err)
			}
		}
		f.Close()
	}
}

func TestFiltersAndCounters(t *testing.T) {
	in := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1, DstPort: 2}.Build(t)
	notERSPAN := []byte{0x00, 0x00, 0x08, 0x00, 0x45}
	typeI := append([]byte{0x00, 0x00, 0x88, 0xBE}, in...)
	path := writePcap(t,
		testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{SessionID: 1}, in)),
		testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{SessionID: 2}, in)),
		testutil.WrapOuter(t, net.ParseIP("192.0.2.99"), v4b, gre(erspan.Header{SessionID: 1, Seq: 1}, in)),
		testutil.WrapOuter(t, v4a, v4b, notERSPAN),
		testutil.WrapOuter(t, v4a, v4b, typeI),
		testutil.WrapOuter(t, v4a, v4b, []byte{0x10, 0x00, 0x88, 0xBE, 0}), // short
	)
	recs, st := run(t, path, func(c *config.Recv) { c.SessionID = 1; c.From = "192.0.2.1" })
	if len(recs) != 1 || st.Filtered != 2 || st.NonERSPAN != 1 || st.Unsupported != 1 || st.DecodeErrors != 1 {
		t.Fatalf("recs=%d stats=%+v", len(recs), st)
	}
	_, st = run(t, path, nil)
	if st.Decoded != 3 || st.Filtered != 0 {
		t.Fatalf("unfiltered stats=%+v", st)
	}
}

func TestSeqTracking(t *testing.T) {
	in := testutil.Frame{}.Build(t)
	var frames [][]byte
	for _, s := range []uint32{0, 1, 3, 2, 3} {
		frames = append(frames, testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{Seq: s}, in)))
	}
	// A second session from the same source has its own sequence space.
	frames = append(frames, testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{Seq: 100, SessionID: 5}, in)))
	_, st := run(t, writePcap(t, frames...), nil)
	// 1->3 loses 1; the late 2 and duplicate 3 count as reordered.
	if st.SeqLost != 1 || st.SeqReordered != 2 {
		t.Fatalf("stats=%+v", st)
	}
}

func TestSeqWrapNoLoss(t *testing.T) {
	in := testutil.Frame{}.Build(t)
	var frames [][]byte
	for _, s := range []uint32{0xFFFFFFFE, 0xFFFFFFFF, 0, 1} {
		frames = append(frames, testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{Seq: s}, in)))
	}
	if _, st := run(t, writePcap(t, frames...), nil); st.SeqLost != 0 || st.SeqReordered != 0 {
		t.Fatalf("stats=%+v", st)
	}
}

func serialize(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

// split cuts p into fragments of at most n bytes (n multiple of 8).
func split(p []byte, n int) (offs []int, chunks [][]byte) {
	for off := 0; off < len(p); off += n {
		offs = append(offs, off)
		chunks = append(chunks, p[off:min(off+n, len(p))])
	}
	return
}

func bigFrame(t *testing.T) []byte {
	return testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 7, DstPort: 9, PayloadLen: 3000}.Build(t)
}

func TestIPv4Reassembly(t *testing.T) {
	inner := bigFrame(t)
	offs, chunks := split(gre(erspan.Header{SessionID: 3}, inner), 1480)
	var frames [][]byte
	for _, i := range []int{2, 0, 1} { // out of order
		var flags layers.IPv4Flag
		if i < len(chunks)-1 {
			flags = layers.IPv4MoreFragments
		}
		frames = append(frames, serialize(t,
			&layers.Ethernet{SrcMAC: testutil.MACA, DstMAC: testutil.MACB, EthernetType: layers.EthernetTypeIPv4},
			&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolGRE, Id: 4321, Flags: flags,
				FragOffset: uint16(offs[i] / 8), SrcIP: v4a, DstIP: v4b},
			gopacket.Payload(chunks[i])))
	}
	recs, st := run(t, writePcap(t, frames...), nil)
	if st.Fragments != 3 || st.Reassembled != 1 || st.Decoded != 1 || len(recs) != 1 || recs[0].Length != len(inner) || recs[0].DstPort != 9 {
		t.Fatalf("stats=%+v recs=%+v", st, recs)
	}
}

func v6frag(t *testing.T, id uint32, off int, more bool, chunk []byte) []byte {
	return serialize(t,
		&layers.Ethernet{SrcMAC: testutil.MACA, DstMAC: testutil.MACB, EthernetType: layers.EthernetTypeIPv6},
		&layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolIPv6Fragment, SrcIP: v6a, DstIP: v6b},
		&layers.IPv6Fragment{NextHeader: layers.IPProtocolGRE, FragmentOffset: uint16(off / 8), MoreFragments: more, Identification: id},
		gopacket.Payload(chunk))
}

func TestIPv6Reassembly(t *testing.T) {
	inner := bigFrame(t)
	offs, chunks := split(gre(erspan.Header{SessionID: 4}, inner), 1448)
	var frames [][]byte
	for _, i := range []int{1, 2, 0} {
		frames = append(frames, v6frag(t, 99, offs[i], i < len(chunks)-1, chunks[i]))
	}
	// An incomplete datagram (missing middle) never completes.
	frames = append(frames, v6frag(t, 100, 0, true, chunks[0]), v6frag(t, 100, offs[2], false, chunks[2]))
	recs, st := run(t, writePcap(t, frames...), nil)
	if st.Fragments != 5 || st.Reassembled != 1 || st.Decoded != 1 || len(recs) != 1 || recs[0].Length != len(inner) {
		t.Fatalf("stats=%+v recs=%d", st, len(recs))
	}
}

func TestReasm6Limits(t *testing.T) {
	r := newReasm6()
	ip := &layers.IPv6{SrcIP: v6a, DstIP: v6b}
	now := time.Now()
	for i := 0; i < reasmMaxPending+5; i++ {
		f := &layers.IPv6Fragment{Identification: uint32(i), MoreFragments: true}
		f.Payload = make([]byte, 8)
		r.add(ip, f, now)
	}
	if len(r.m) != reasmMaxPending || r.dropped != 5 {
		t.Fatalf("pending=%d dropped=%d", len(r.m), r.dropped)
	}
	r.expire(now.Add(reasmTimeout + time.Second))
	if len(r.m) != 0 || r.dropped != 5+reasmMaxPending {
		t.Fatalf("after expire pending=%d dropped=%d", len(r.m), r.dropped)
	}
	// Data beyond the final fragment is inconsistent and dropped, not a panic.
	a := &layers.IPv6Fragment{Identification: 1, MoreFragments: true}
	a.Payload = make([]byte, 64)
	b := &layers.IPv6Fragment{Identification: 1, FragmentOffset: 1}
	b.Payload = make([]byte, 8)
	r.add(ip, a, now)
	if _, _, done := r.add(ip, b, now); done || len(r.m) != 0 {
		t.Fatalf("inconsistent datagram accepted")
	}
}

// TestLoopbackLinkType covers macOS lo0 (DLT_NULL) captures.
func TestLoopbackLinkType(t *testing.T) {
	in := testutil.Frame{}.Build(t)
	ipPkt := serialize(t, &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolGRE, SrcIP: v4a, DstIP: v4b},
		gopacket.Payload(gre(erspan.Header{SessionID: 8}, in)))
	frame := binary.LittleEndian.AppendUint32(nil, 2) // AF_INET, host byte order
	frame = append(frame, ipPkt...)

	path := filepath.Join(t.TempDir(), "null.pcap")
	f, _ := os.Create(path)
	w := pcapgo.NewWriter(f)
	_ = w.WriteFileHeader(65535, layers.LinkTypeNull)
	_ = w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}, frame)
	f.Close()

	recs, st := run(t, path, nil)
	if len(recs) != 1 || recs[0].SessionID != 8 {
		t.Fatalf("stats=%+v", st)
	}
}

func TestColumnsCoverConfig(t *testing.T) {
	for _, c := range config.AllColumns {
		if _, ok := Columns[c]; !ok {
			t.Errorf("no column metadata for %q", c)
		}
	}
	if len(Columns) != len(config.AllColumns) {
		t.Errorf("Columns has %d entries, config.AllColumns %d", len(Columns), len(config.AllColumns))
	}
}

func TestFlowsFlushedAtEnd(t *testing.T) {
	in := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 40000, DstPort: 53}.Build(t)
	path := writePcap(t,
		testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{SessionID: 4, Seq: 0}, in)),
		testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{SessionID: 4, Seq: 3}, in))) // 2 lost
	c := config.Default().Recv
	c.ReadFile = path
	var flows []analysis.FlowRecord
	r, err := Open(c, config.Default().Analysis, Sinks{Flow: func(f analysis.FlowRecord) { flows = append(flows, f) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 || flows[0].Reason != "shutdown" || flows[0].ClientPkts != 2 || flows[0].Session != 4 ||
		flows[0].Client != "10.0.0.1:40000" || flows[0].ERSPANLoss != 2 {
		t.Fatalf("flows %+v", flows)
	}
}

func TestParsersRunOnDecapsulatedFrames(t *testing.T) {
	q := gopacket.NewSerializeBuffer()
	_ = (&layers.DNS{ID: 7, Questions: []layers.DNSQuestion{{Name: []byte("cloud.vendor.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}).
		SerializeTo(q, gopacket.SerializeOptions{FixLengths: true})
	in := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.53"), Proto: "udp", SrcPort: 40000, DstPort: 53, Payload: q.Bytes()}.Build(t)
	recs, st := runWith(t, writePcap(t, testutil.WrapOuter(t, v4a, v4b, gre(erspan.Header{SessionID: 1}, in))), nil, func(r *Receiver) {
		as := r.Assets().Snapshot()
		if len(as) != 1 || as[0].MAC != "02:00:00:00:00:0a" || as[0].Best("domain") != "cloud.vendor.example" ||
			as[0].Best("mac_randomized") != "true" || len(as[0].Sessions) != 1 || as[0].Sessions[0] != 1 {
			t.Errorf("assets %+v", as)
		}
	})
	if len(recs) != 1 || recs[0].App == nil || recs[0].App.Protocol != "dns" || recs[0].App.Info != "dns query A cloud.vendor.example" {
		t.Fatalf("records %+v", recs)
	}
	if st.Parsers["dns"].Successes != 1 {
		t.Fatalf("parser stats %+v", st.Parsers)
	}
	if got := recs[0].Field("app") + "|" + recs[0].Field("info"); got != "dns|dns query A cloud.vendor.example" {
		t.Fatalf("columns %q", got)
	}
}
