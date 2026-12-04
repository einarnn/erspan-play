package dns

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/testutil"
)

func wire(t *testing.T, m *layers.DNS) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func udp(t *testing.T, src, dst string, sport, dport uint16, payload []byte) []byte {
	return testutil.Frame{SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), Proto: "udp", SrcPort: sport, DstPort: dport, Payload: payload}.Build(t)
}

func q(n string, typ layers.DNSType) layers.DNSQuestion {
	return layers.DNSQuestion{Name: []byte(n), Type: typ, Class: layers.DNSClassIN}
}

func TestUnicastQueryAndResponse(t *testing.T) {
	query := udp(t, "10.0.0.1", "10.0.0.53", 40000, 53, wire(t, &layers.DNS{ID: 0x1234, RD: true,
		Questions: []layers.DNSQuestion{q("telemetry.vendor.example", layers.DNSTypeA)}}))
	res := parsertest.Parse(t, New(), query)
	parsertest.WantHints(t, res, testutil.MACA.String(), "domain=telemetry.vendor.example")
	if res.Txn == nil || !res.Txn.Request || res.Txn.Key != "4660" || res.Tags[0] != "q:A" {
		t.Fatalf("txn %+v tags %v", res.Txn, res.Tags)
	}
	parsertest.Equal(t, "info", res.Info, "dns query A telemetry.vendor.example")
	ts := parsertest.Tshark(t, query, "dns.id", "dns.qry.name")
	parsertest.Equal(t, "qname", strings.TrimPrefix(res.Detail.(*Detail).Questions[0], "A "), ts["dns.qry.name"])

	resp := udp(t, "10.0.0.53", "10.0.0.1", 53, 40000, wire(t, &layers.DNS{ID: 0x1234, QR: true, RA: true,
		Questions: []layers.DNSQuestion{q("telemetry.vendor.example", layers.DNSTypeA)},
		Answers: []layers.DNSResourceRecord{{Name: []byte("telemetry.vendor.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN,
			TTL: 60, IP: net.IPv4(192, 0, 2, 7)}}}))
	res = parsertest.Parse(t, New(), resp)
	parsertest.WantHints(t, res, "", "role=dns-server")
	parsertest.NoHint(t, res, "domain")
	if res.Txn == nil || res.Txn.Request || res.Txn.Outcome != "NOERROR" || len(res.Tags) != 0 {
		t.Fatalf("txn %+v tags %v", res.Txn, res.Tags)
	}
	ts = parsertest.Tshark(t, resp, "dns.a", "dns.flags.rcode")
	parsertest.Equal(t, "answer", res.Detail.(*Detail).Answers[0], "telemetry.vendor.example A "+ts["dns.a"])
}

func TestReverseQueryNotADomainHint(t *testing.T) {
	f := udp(t, "10.0.0.1", "10.0.0.53", 40000, 53, wire(t, &layers.DNS{ID: 1,
		Questions: []layers.DNSQuestion{q("7.2.0.192.in-addr.arpa", layers.DNSTypePTR)}}))
	parsertest.NoHint(t, parsertest.Parse(t, New(), f), "domain")
}

func TestMDNSPrinterAnnouncement(t *testing.T) {
	inst := "HP LaserJet M404n [A1B2C3]._ipp._tcp.local"
	rr := func(n string, typ layers.DNSType) layers.DNSResourceRecord {
		return layers.DNSResourceRecord{Name: []byte(n), Type: typ, Class: layers.DNSClassIN, TTL: 120}
	}
	ptr := rr("_ipp._tcp.local", layers.DNSTypePTR)
	ptr.PTR = []byte(inst)
	svc := rr("_services._dns-sd._udp.local", layers.DNSTypePTR)
	svc.PTR = []byte("_printer._tcp.local")
	srv := rr(inst, layers.DNSTypeSRV)
	srv.SRV = layers.DNSSRV{Port: 631, Name: []byte("NPI1A2B3C.local")}
	txt := rr(inst, layers.DNSTypeTXT)
	txt.TXTs = [][]byte{[]byte("txtvers=1"), []byte("ty=HP LaserJet Pro M404n"), []byte("usb_MFG=HP"), []byte("usb_MDL=LaserJet Pro M404n")}
	a := rr("NPI1A2B3C.local", layers.DNSTypeA)
	a.IP = net.IPv4(10, 0, 0, 50)
	f := udp(t, "10.0.0.50", "224.0.0.251", 5353, 5353, wire(t, &layers.DNS{QR: true, AA: true,
		Answers: []layers.DNSResourceRecord{ptr, svc, srv, txt}, Additionals: []layers.DNSResourceRecord{a}}))
	res := parsertest.Parse(t, New(), f)
	parsertest.WantHints(t, res, testutil.MACA.String(), "service=_ipp._tcp", "service=_printer._tcp",
		"device_name=HP LaserJet M404n [A1B2C3]", "hostname=NPI1A2B3C", "model=HP LaserJet Pro M404n",
		"vendor=HP", "model=LaserJet Pro M404n", "ip=10.0.0.50")
	if res.Txn != nil {
		t.Fatal("mDNS has no request/response pairing")
	}
	ts := parsertest.Tshark(t, f, "dns.ptr.domain_name", "dns.srv.target", "dns.a")
	parsertest.Equal(t, "ptr", strings.Split(ts["dns.ptr.domain_name"], ",")[0], inst)
	parsertest.Equal(t, "srv", ts["dns.srv.target"], "NPI1A2B3C.local")
	parsertest.Equal(t, "a", ts["dns.a"], "10.0.0.50")
}

func TestLLMNRResponse(t *testing.T) {
	f := udp(t, "10.0.0.9", "10.0.0.1", 5355, 50000, wire(t, &layers.DNS{ID: 7, QR: true,
		Questions: []layers.DNSQuestion{q("WS-0042", layers.DNSTypeA)},
		Answers: []layers.DNSResourceRecord{{Name: []byte("WS-0042"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 30,
			IP: net.IPv4(10, 0, 0, 9)}}}))
	res := parsertest.Parse(t, New(), f)
	parsertest.WantHints(t, res, "", "hostname=WS-0042", "ip=10.0.0.9")
	parsertest.Equal(t, "variant", res.Detail.(*Detail).Variant, "llmnr")
}

func TestDNSOverTCP(t *testing.T) {
	msg := wire(t, &layers.DNS{ID: 99, Questions: []layers.DNSQuestion{q("example.org", layers.DNSTypeAAAA)}})
	payload := append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
	f := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.53"), Proto: "tcp", SrcPort: 40001, DstPort: 53, TCPAck: true, Payload: payload}.Build(t)
	res := parsertest.Parse(t, New(), f)
	parsertest.WantHints(t, res, "", "domain=example.org")
	// A continuation segment (no length prefix) is not decoded.
	pk := parsertest.Packet(t, f)
	pk.Payload = msg[5:]
	if _, err := New().Parse(pk); err == nil {
		t.Fatal("continuation segment should not parse")
	}
}

func TestGarbageRejected(t *testing.T) {
	pk := parsertest.Packet(t, udp(t, "10.0.0.1", "10.0.0.2", 40000, 9999, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")))
	if New().Sniff(pk) != 0 {
		t.Fatal("HTTP sniffed as DNS")
	}
	if _, err := New().Parse(pk); err == nil {
		t.Fatal("HTTP parsed as DNS")
	}
}
