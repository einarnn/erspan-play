package dicom

import (
	"testing"

	"erspan-generator/internal/analysis"
)

func FuzzParse(f *testing.F) {
	f.Add(assoc(1, "PACS", "CT01", [][]byte{rqContext(1, ctImage, explicit)}, geImplUID, "GE"))
	f.Add(assoc(2, "PACS", "CT01", [][]byte{acContext(1, 0, explicit)}, dcmtkUID, "X"))
	f.Add(pdu(4, cat(pdv(1, 3, storeRQ(5)), pdv(1, 2, ctDataset("GE", "Revolution CT", "SN")))))
	p := New(nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		fl := &analysis.Flow{}
		for _, pii := range []bool{false, true} {
			pk := &analysis.Packet{Transport: analysis.TransportTCP, SrcPort: 50000, DstPort: 104, Payload: b, L4Len: len(b),
				Flow: fl, Opts: analysis.Options{PII: pii}}
			p.Sniff(pk)
			_, _ = p.Parse(pk)
		}
	})
}
