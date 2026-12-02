package receiver

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"erspan-generator/internal/capture"
	"erspan-generator/internal/sender"
	"erspan-generator/internal/testutil"
)

// TestSenderToReceiver: pcap replay -> sender -> fake transport -> outer pcap
// -> receiver, over IPv4 and IPv6, with MTU truncation.
func TestSenderToReceiver(t *testing.T) {
	in := []testutil.Frame{
		{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1000, DstPort: 53},
		{VLAN: 42, PCP: 3, SrcIP: v6a, DstIP: v6b, Proto: "tcp", SrcPort: 2000, DstPort: 443, TCPSyn: true, TCPAck: true},
		{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1, DstPort: 2, PayloadLen: 4000},
		{},
	}
	var frames [][]byte
	for _, f := range in {
		frames = append(frames, f.Build(t))
	}
	inPath := writePcap(t, frames...)

	for _, outer := range [][2]net.IP{{v4a, v4b}, {v6a, v6b}} {
		src, err := capture.Open(capture.Options{File: inPath})
		if err != nil {
			t.Fatal(err)
		}
		col := &testutil.Collector{}
		s := sender.New(src, col, sender.Params{SessionID: 55, Index: 1, MaxInner: 1400}, sender.Info{})
		if err := s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		outPath := filepath.Join(t.TempDir(), "outer.pcap")
		col.WriteOuterPcap(t, outPath, outer[0], outer[1])

		recs, st := run(t, outPath, nil)
		if st.Decoded != 4 || st.SeqLost != 0 || len(recs) != 4 {
			t.Fatalf("stats=%+v", st)
		}
		for i, r := range recs {
			if r.Seq != uint32(i) || r.SessionID != 55 || r.OuterSrc != outer[0].String() {
				t.Errorf("rec %d header: %+v", i, r)
			}
		}
		if r := recs[1]; r.VLAN != 42 || r.COS != 3 || r.TCPFlags != "SA" || r.SrcIP != "2001:db8::1" || r.DstPort != 443 {
			t.Errorf("tagged v6 tcp: %+v", r)
		}
		if r := recs[2]; !r.Truncated || r.Length != 1400 || r.Protocol != "UDP" {
			t.Errorf("truncated: %+v", r)
		}
		if r := recs[3]; r.Protocol != "ARP" || r.Truncated {
			t.Errorf("arp: %+v", r)
		}
	}
}
