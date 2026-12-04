package all

import (
	"math/rand/v2"
	"testing"

	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/refdata"
)

// TestNoPanicsOnGarbage runs every parser directly (without the registry's
// recover) over random payloads with the signatures that select it.
func TestNoPanicsOnGarbage(t *testing.T) {
	db, _ := refdata.Default()
	ps := Parsers(db)
	names := map[string]bool{}
	for _, p := range ps {
		names[p.Name()] = true
	}
	for _, want := range []string{"lldp", "cdp", "dhcp", "dns", "radius", "bacnet", "modbus", "hl7", "dicom", "tls"} {
		if !names[want] {
			t.Errorf("parser %s not registered", want)
		}
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 20000 {
		b := make([]byte, rng.IntN(600))
		for j := range b {
			b[j] = byte(rng.Uint32())
		}
		if len(b) > 240 && i%2 == 0 {
			copy(b[236:], []byte{0x63, 0x82, 0x53, 0x63}) // DHCP cookie
		}
		if len(b) > 6 && i%4 == 1 {
			b[0], b[1], b[4] = 0x81, byte(i%13), 0x01 // BVLC + NPDU version
		}
		if len(b) > 4 && i%3 == 0 {
			b[2], b[3] = byte(len(b)>>8), byte(len(b)) // RADIUS length
		}
		pks := []*analysis.Packet{
			{Transport: analysis.TransportUDP, SrcPort: 40000, DstPort: []uint16{53, 67, 547, 1812, 5353, 47808}[i%6], Payload: b, L4Len: len(b) + i%2},
			{Transport: analysis.TransportTCP, SrcPort: 40000, DstPort: 53, Payload: b, TCP: &layers.TCP{}},
			{Transport: analysis.TransportTCP, SrcPort: 40000, DstPort: 2575, Payload: append([]byte("\x0bMSH|^~\\&|"), b...), TCP: &layers.TCP{}},
			{Transport: analysis.TransportTCP, SrcPort: 40000, DstPort: 104, Payload: append([]byte{4, 0, 0, 0, 1, 0}, b...), TCP: &layers.TCP{}},
			{Transport: analysis.TransportTCP, SrcPort: 40000, DstPort: 443, Payload: append([]byte{0x16, 3, 1, byte(len(b) >> 8), byte(len(b)), 1}, b...), TCP: &layers.TCP{}},
			{Transport: analysis.TransportTCP, SrcPort: 502, DstPort: 40000, Payload: append([]byte{0, 1, 0, 0, 0, byte(len(b) + 1)}, b...), TCP: &layers.TCP{}},
			{Transport: analysis.TransportL2, EtherType: layers.EthernetTypeLinkLayerDiscovery, L2Payload: b},
			{Transport: analysis.TransportL2, LLC: &layers.LLC{DSAP: 0x82, SSAP: 0x82}, L2Payload: append([]byte{1}, b...)},
			{Transport: analysis.TransportL2, SNAP: &layers.SNAP{OrganizationalCode: []byte{0, 0, 0x0c}, Type: layers.EthernetTypeCiscoDiscovery}, L2Payload: b},
		}
		for _, pk := range pks {
			for _, p := range ps {
				if !handles(p, pk.Transport) {
					continue
				}
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Fatalf("%s panicked on %x: %v", p.Name(), b, r)
						}
					}()
					p.Sniff(pk)
					_, _ = p.Parse(pk)
				}()
			}
		}
	}
}

func handles(p analysis.Parser, tr analysis.Transport) bool {
	for _, x := range p.Transports() {
		if x == tr {
			return true
		}
	}
	return false
}
