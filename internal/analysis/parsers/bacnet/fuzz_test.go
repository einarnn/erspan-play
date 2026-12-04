package bacnet

import (
	"testing"

	"erspan-generator/internal/analysis"
)

// FuzzParse feeds arbitrary BVLC payloads to the hand-written decoder.
func FuzzParse(f *testing.F) {
	pv := cat(ctx(0, oid(0, 1)...), open(1), ctx(2, propPresentValue), open(4), app(appReal, 0x41, 0xac, 0, 0), closeT(4), closeT(1))
	f.Add(bvlc(0x0a, cat([]byte{0x01, 0x08, 0x00, 0x05, 0x01, 0x0a}, rpmACK(7, pv))))
	f.Add(bvlc(0x0b, cat([]byte{0x01, 0x20, 0xff, 0xff, 0x00, 0xff}, iAm(1234, 5))))
	f.Add(bvlc(0x04, cat([]byte{10, 0, 1, 5, 0xba, 0xc0}, []byte{0x01, 0x00}, iAm(77, 5))))
	f.Add(bvlc(0x0a, cat([]byte{0x01, 0x24, 0x00, 0x05, 0x01, 0x0a, 0xff},
		[]byte{0x00, 0x05, 0x01, svcWriteProperty}, ctx(0, oid(objDevice, 5001)...), ctx(1, propObjectName), open(3), str("x"), closeT(3))))
	p := New(nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, opts := range []analysis.Options{{}, {Values: true}} {
			pk := &analysis.Packet{Transport: analysis.TransportUDP, SrcPort: 47808, DstPort: 47808, Payload: b, L4Len: len(b), Opts: opts}
			p.Sniff(pk)
			_, _ = p.Parse(pk)
		}
	})
}
