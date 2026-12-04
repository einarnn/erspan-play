package hl7

import (
	"testing"

	"erspan-generator/internal/analysis"
)

func FuzzParse(f *testing.F) {
	f.Add(mllp(oru...))
	f.Add([]byte("MSH|^~\\&|Lab\\T\\Path\\F\\X|St. Jos\xe9|LIS|H|||ADT^A01|C1|P|2.3.1||||||8859/1\r"))
	f.Add(mllp(`MSH#*~\&#Analyzer*X#LAB#LIS#H###OUL*R22#C2#P#2.5.1`, `MSA#AA#C1`))
	p := New()
	f.Fuzz(func(t *testing.T, b []byte) {
		fl := &analysis.Flow{}
		for _, pii := range []bool{false, true} {
			pk := &analysis.Packet{Transport: analysis.TransportTCP, SrcPort: 50000, DstPort: 2575, Payload: b, L4Len: len(b),
				Flow: fl, Opts: analysis.Options{PII: pii}}
			p.Sniff(pk)
			_, _ = p.Parse(pk) // second iteration exercises the continuation path
		}
	})
}
