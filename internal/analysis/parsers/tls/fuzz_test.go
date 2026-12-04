package tls

import (
	"testing"

	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/config"
)

// FuzzParse feeds the input as two TCP segments of one flow (split at a
// point chosen by the first byte), so the reassembler is exercised too.
func FuzzParse(f *testing.F) {
	f.Add(append([]byte{40}, record(recHandshake, 0x0301, browserHello(32))...))
	f.Add(append([]byte{0}, record(recHandshake, 0x0303, serverHello(nil, 0x1301, ext(extSupportedVersions, u16(0x0304))))...))
	f.Add(append([]byte{9}, record(recHandshake, 0x0303, hsMsg(hsCertificate, vec24(vec24([]byte{0x30, 0x03, 1, 2, 3}))))...))
	f.Add([]byte{3, 0x15, 3, 3, 0, 2, 2, 40})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			return
		}
		p := New()
		cut := 1 + int(b[0])%len(b)
		b = b[1:]
		cut = min(cut-1, len(b))
		pk := &analysis.Packet{Transport: analysis.TransportTCP, SrcPort: 51000, DstPort: 443, Payload: b, L4Len: len(b), TCP: &layers.TCP{}}
		p.Sniff(pk)
		_, _ = p.Parse(pk) // stateless
		an, err := analysis.NewAnalyzer([]analysis.Parser{p}, config.Default().Analysis, analysis.Sinks{})
		if err != nil {
			t.Fatal(err)
		}
		for i, seg := range [][]byte{b[:cut], b[cut:]} {
			seq := uint32(0)
			if i == 1 {
				seq = uint32(cut)
			}
			an.Process(&analysis.Packet{Transport: analysis.TransportTCP, SrcPort: 51000, DstPort: 443, Payload: seg,
				L4Len: len(seg), IPLen: 40 + len(seg), TCP: &layers.TCP{Seq: seq, ACK: true}})
		}
	})
}
