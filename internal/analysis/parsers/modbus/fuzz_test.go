package modbus

import (
	"testing"

	"erspan-generator/internal/analysis"
)

func FuzzParse(f *testing.F) {
	f.Add(devIDResponse(1, 1))
	f.Add(adu(7, 1, 3, 4, 0x04, 0xd2, 0x00, 0x2a))
	f.Add(adu(7, 1, 16, 0, 1, 0, 2, 4, 0, 1, 0, 2))
	f.Add(adu(3, 255, 17, 6, 1, 0xff, 'A', 'B', 'C', 'D'))
	p := New()
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, ports := range [][2]uint16{{50000, 502}, {502, 50000}} { // request, response
			pk := &analysis.Packet{Transport: analysis.TransportTCP, SrcPort: ports[0], DstPort: ports[1], Payload: b,
				L4Len: len(b) + 1, Opts: analysis.Options{Values: true}}
			p.Sniff(pk)
			_, _ = p.Parse(pk)
		}
	})
}
