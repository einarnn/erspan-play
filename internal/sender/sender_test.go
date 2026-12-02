package sender

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/capture"
	"erspan-generator/internal/erspan"
	"erspan-generator/internal/testutil"
)

// fakeSource replays frames; block=true makes it wait for Close at the end
// (like a live interface) instead of returning io.EOF.
type fakeSource struct {
	frames [][]byte
	ci     []gopacket.CaptureInfo
	block  bool
	i      int
	done   chan struct{}
	once   sync.Once
}

func newFake(block bool, frames ...[]byte) *fakeSource {
	f := &fakeSource{frames: frames, block: block, done: make(chan struct{})}
	for _, fr := range frames {
		f.ci = append(f.ci, gopacket.CaptureInfo{CaptureLength: len(fr), Length: len(fr), Timestamp: time.Now()})
	}
	return f
}

func (f *fakeSource) ReadPacket() ([]byte, gopacket.CaptureInfo, error) {
	if f.i < len(f.frames) {
		f.i++
		return f.frames[f.i-1], f.ci[f.i-1], nil
	}
	if f.block {
		<-f.done
		return nil, gopacket.CaptureInfo{}, capture.ErrClosed
	}
	return nil, gopacket.CaptureInfo{}, io.EOF
}
func (f *fakeSource) LinkType() layers.LinkType { return layers.LinkTypeEthernet }
func (f *fakeSource) Stats() capture.Stats      { return capture.Stats{Dropped: 3} }
func (f *fakeSource) Close()                    { f.once.Do(func() { close(f.done) }) }

func frames(t *testing.T) [][]byte {
	return [][]byte{
		testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1000, DstPort: 53}.Build(t),
		testutil.Frame{VLAN: 42, PCP: 5, SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "tcp", SrcPort: 2000, DstPort: 443, TCPSyn: true}.Build(t),
		testutil.Frame{SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2"), Proto: "udp", SrcPort: 1, DstPort: 2, PayloadLen: 2000}.Build(t),
		testutil.Frame{}.Build(t), // ARP
	}
}

func TestPipelineTshark(t *testing.T) {
	in := frames(t)
	src := newFake(false, in...)
	col := &testutil.Collector{}
	s := New(src, col, Params{SessionID: 77, Index: 9, MaxInner: 1464}, Info{})
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if st.Captured != 4 || st.Sent != 4 || st.Truncated != 1 || st.SendErrors != 0 || st.KernelDropped != 3 {
		t.Fatalf("stats: %+v", st)
	}

	path := filepath.Join(t.TempDir(), "out.pcap")
	col.WriteOuterPcap(t, path, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"))
	rows := testutil.Tshark(t, path, "gre.sequence_number", "erspan.spanid", "erspan.index", "erspan.vlan",
		"erspan.cos", "erspan.encap", "erspan.truncated", "frame.len")
	want := [][]string{
		{"0", "77", "9", "0", "0", "0", "0", ""},
		{"1", "77", "9", "42", "5", "3", "0", ""},
		{"2", "77", "9", "0", "0", "0", "1", ""},
		{"3", "77", "9", "0", "0", "0", "0", ""},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows: %v", rows)
	}
	for i := range want {
		for j := 0; j < 7; j++ {
			if rows[i][j] != want[i][j] {
				t.Errorf("pkt %d col %d: got %q want %q", i, j, rows[i][j], want[i][j])
			}
		}
	}
	// Truncated packet: outer frame = 14 eth + 20 IPv4 + 16 + 1464 inner = MTU 1500 + 14.
	if n, _ := strconv.Atoi(rows[2][7]); n != 1514 {
		t.Errorf("truncated outer frame length %d, want 1514", n)
	}
	// Inner frames carried byte-for-byte.
	for i, p := range col.Sent() {
		_, inner, err := erspan.Parse(p)
		if err != nil {
			t.Fatal(err)
		}
		want := in[i]
		if len(want) > 1464 {
			want = want[:1464]
		}
		if string(inner) != string(want) {
			t.Errorf("pkt %d inner frame differs", i)
		}
	}
}

func TestSnaplenTruncationSetsTBit(t *testing.T) {
	fr := frames(t)[0]
	src := newFake(false, fr)
	src.ci[0].Length = len(fr) + 100 // captured short by snaplen
	col := &testutil.Collector{}
	s := New(src, col, Params{MaxInner: 9000}, Info{})
	_ = s.Run(context.Background())
	h, _, err := erspan.Parse(col.Sent()[0])
	if err != nil || !h.Truncated {
		t.Fatalf("want T bit: %+v %v", h, err)
	}
}

func TestSendErrorsCountedAndSeqAdvances(t *testing.T) {
	col := &testutil.Collector{Err: errors.New("boom")}
	s := New(newFake(false, frames(t)...), col, Params{MaxInner: 9000}, Info{})
	_ = s.Run(context.Background())
	if st := s.Stats(); st.SendErrors != 4 || st.Sent != 0 || st.LastError != "boom" {
		t.Fatalf("stats: %+v", st)
	}
	if s.seq != 4 {
		t.Fatalf("seq %d, want 4", s.seq)
	}
}

func TestCancelStopsLiveSource(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := New(newFake(true, frames(t)[0]), &testutil.Collector{}, Params{MaxInner: 9000}, Info{})
	done := make(chan error)
	go func() { done <- s.Run(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if s.Stats().Sent != 1 {
		t.Fatal("expected 1 sent")
	}
}
