package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/config"
	"erspan-generator/internal/testutil"
)

var (
	cliMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x10}
	srvMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x20}
)

// --- builders ---

func u16(v ...uint16) []byte {
	var b []byte
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}

func cat(bs ...[]byte) []byte {
	var out []byte
	for _, b := range bs {
		out = append(out, b...)
	}
	return out
}

func vec8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }
func vec16(b []byte) []byte { return append(u16(uint16(len(b))), b...) }
func vec24(b []byte) []byte {
	return append([]byte{byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
}

func ext(typ uint16, v []byte) []byte { return cat(u16(typ, uint16(len(v))), v) }

func hsMsg(typ byte, body []byte) []byte { return append([]byte{typ}, vec24(body)...) }

func record(typ byte, ver uint16, body []byte) []byte {
	return cat([]byte{typ}, u16(ver, uint16(len(body))), body)
}

func clientHello(ciphers []uint16, exts ...[]byte) []byte {
	random, sid := make([]byte, 32), make([]byte, 32)
	for i := range random {
		random[i], sid[i] = byte(i), byte(0xa0+i)
	}
	return hsMsg(hsClientHello, cat(u16(0x0303), random, vec8(sid), vec16(u16(ciphers...)), vec8([]byte{0}), vec16(cat(exts...))))
}

func serverHello(random []byte, cipher uint16, exts ...[]byte) []byte {
	if random == nil {
		random = make([]byte, 32)
	}
	return hsMsg(hsServerHello, cat(u16(0x0303), random, vec8(make([]byte, 32)), u16(cipher), []byte{0}, vec16(cat(exts...))))
}

func sni(name string) []byte { return ext(extSNI, vec16(cat([]byte{0}, vec16([]byte(name))))) }

func alpn(names ...string) []byte {
	var l []byte
	for _, n := range names {
		l = append(l, vec8([]byte(n))...)
	}
	return ext(extALPN, vec16(l))
}

// The ClientHello whose fingerprint is worked out by hand in
// TestFingerprint. GREASE values: cipher 1a1a, extensions 2a2a and 4a4a,
// group 3a3a, version 7a7a, PSK mode 2a.
func browserHello(keyShare int) []byte {
	return clientHello([]uint16{0x1a1a, 0x1301, 0xc02b},
		ext(0x2a2a, nil),
		sni("pacs.example"),
		ext(extSupportedGroups, vec16(u16(0x3a3a, 0x001d, 0x0017))),
		alpn("h2", "http/1.1"),
		ext(extSupportedVersions, vec8(u16(0x7a7a, 0x0304, 0x0303))),
		ext(extPSKModes, vec8([]byte{0x2a, 0x01})),
		ext(0x0033, vec16(cat(u16(0x11ec, uint16(keyShare)), make([]byte, keyShare)))),
		ext(extSigAlgs, vec16(u16(0x0403, 0x0804))),
		ext(0x0017, nil),
		ext(0xff01, []byte{0}),
		ext(0x000b, vec8([]byte{0})),
		ext(0x4a4a, []byte{0}),
	)
}

const browserFP = "tls/1/(0303)(0a0a1301c02b)[(0000)(000a000800060a0a001d0017)(000b00020100)(000d0006000404030804)" +
	"(0010000e000c02683208687474702f312e31)(0017)(002b0007060a0a03040303)(002d0003020b01)(0033)(0a0a)(0a0a)(ff01)]"

// conv builds the two directions of one TCP connection with consistent
// sequence numbers.
type conv struct {
	t    *testing.T
	seq  [2]uint32
	port uint16
}

func newConv(t *testing.T, port uint16) *conv {
	return &conv{t: t, seq: [2]uint32{1000, 9000}, port: port}
}

func (c *conv) frame(fromClient bool, p []byte) []byte {
	f := testutil.Frame{SrcMAC: cliMAC, DstMAC: srvMAC, SrcIP: net.ParseIP("10.50.0.10"), DstIP: net.ParseIP("10.50.0.20"),
		Proto: "tcp", SrcPort: 51000, DstPort: c.port, TCPAck: true, Seq: c.seq[0], Ack: c.seq[1], Payload: p}
	d := 0
	if !fromClient {
		d = 1
		f.SrcMAC, f.DstMAC, f.SrcIP, f.DstIP, f.SrcPort, f.DstPort = srvMAC, cliMAC, f.DstIP, f.SrcIP, c.port, 51000
		f.Seq, f.Ack = c.seq[1], c.seq[0]
	}
	c.seq[d] += uint32(len(p))
	return f.Build(c.t)
}

// skip advances one direction's sequence without producing a frame (a lost
// segment).
func (c *conv) skip(fromClient bool, n int) {
	if fromClient {
		c.seq[0] += uint32(n)
	} else {
		c.seq[1] += uint32(n)
	}
}

func analyzer(t *testing.T, flows *[]analysis.FlowRecord) *analysis.Analyzer {
	an, err := analysis.NewAnalyzer([]analysis.Parser{New()}, config.Default().Analysis,
		analysis.Sinks{Flow: func(r analysis.FlowRecord) {
			if flows != nil {
				*flows = append(*flows, r)
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	return an
}

func detail(t *testing.T, res *analysis.Result) *Detail {
	t.Helper()
	if res == nil {
		t.Fatal("no result")
	}
	return res.Detail.(*Detail)
}

func pcap(t *testing.T, frames ...[]byte) string {
	path := filepath.Join(t.TempDir(), "t.pcap")
	testutil.WritePcap(t, path, frames...)
	return path
}

// --- tests ---

func TestFingerprint(t *testing.T) {
	c := newConv(t, 443)
	fr := c.frame(true, record(recHandshake, 0x0301, browserHello(32)))
	res := parsertest.Parse(t, New(), fr)
	d := detail(t, res)
	h := d.ClientHello
	parsertest.Equal(t, "fingerprint", h.Fingerprint, browserFP)
	parsertest.Equal(t, "info", res.Info, "ClientHello sni=pacs.example alpn=h2,http/1.1")
	parsertest.Equal(t, "versions", h.SupportedVersions, []string{"TLS 1.3", "TLS 1.2"})
	parsertest.Equal(t, "version", h.Version, "TLS 1.2")
	parsertest.WantHints(t, res, cliMAC.String(), "domain=pacs.example", "fingerprint="+browserFP)
	parsertest.WantHints(t, res, srvMAC.String(), "hostname=pacs.example")
	if res.Confidence != 90 || res.Txn == nil || !res.Txn.Request {
		t.Errorf("confidence %d txn %+v", res.Confidence, res.Txn)
	}

	ts := parsertest.Tshark(t, fr, "tls.handshake.extensions_server_name", "tls.handshake.ciphersuite",
		"tls.handshake.extensions_alpn_str", "tls.handshake.extensions.supported_version", "tls.handshake.version")
	parsertest.Equal(t, "tshark sni", ts["tls.handshake.extensions_server_name"], h.SNI)
	parsertest.Equal(t, "tshark alpn", ts["tls.handshake.extensions_alpn_str"], strings.Join(h.ALPN, ","))
	parsertest.Equal(t, "tshark ciphers", strings.Count(ts["tls.handshake.ciphersuite"], ",")+1, h.CipherSuites)
	parsertest.Equal(t, "tshark versions", ts["tls.handshake.extensions.supported_version"], "0x7a7a,0x0304,0x0303")
	parsertest.Equal(t, "tshark version", ts["tls.handshake.version"], "0x0303")
}

// The extension encodings in the NPF specification's QUIC example are real
// mercury output; the raw values here are their pre-normalisation forms
// with GREASE substituted.
func TestNPFExtensionEncodings(t *testing.T) {
	cases := []struct {
		typ  uint16
		v    []byte
		want string
	}{
		{0x5a5a, nil, "(0a0a)"},
		{0x0000, []byte("anything"), "(0000)"},
		{0x0005, []byte{1, 0, 0, 0, 0}, "(000500050100000000)"},
		{extSupportedGroups, vec16(u16(0xdada, 0x001d, 0x0017, 0x0018, 0x0019)), "(000a000c000a0a0a001d001700180019)"},
		{extSigAlgs, vec16(u16(0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201)),
			"(000d0018001604030804040105030203080508050501080606010201)"},
		{extALPN, vec16(cat(vec8([]byte("h3-29")), vec8([]byte("h3-27")))), "(0010000e000c0568332d32390568332d3237)"},
		{0x001b, []byte{2, 0, 1}, "(001b0003020001)"},
		{extSupportedVersions, vec8(u16(0x9a9a, 0x0304)), "(002b0005040a0a0304)"},
		{extPSKModes, vec8([]byte{1}), "(002d00020101)"},
		{0x0012, nil, "(0012)"},
		// GREASE ALPN name; malformed values are copied raw.
		{extALPN, vec16(cat(vec8([]byte{0x6a, 0x6a}), vec8([]byte("h2")))), "(001000080006" + "02" + "0a0a" + "026832)"},
		{extSupportedGroups, cat(u16(3), u16(0x1a1a), []byte{0}), "(000a0005" + "00031a1a00)"},
		{extSupportedGroups, cat(u16(2), u16(0x1a1a), u16(0x2a2a)), "(000a0006" + "00020a0a2a2a)"}, // trailing bytes raw
		{extPSKModes, []byte{5, 0x2a}, "(002d0002052a)"},
		{extALPN, vec16(cat(vec8([]byte("h2")), []byte{0}, vec8([]byte{0x1a, 0x1a}))), "(00100009000702683200021a1a)"},
		{extALPN, u16(9), "(001000020009)"},
	}
	for _, c := range cases {
		if got := npfExtension(c.typ, c.v); got != c.want {
			t.Errorf("%04x %x: got %s want %s", c.typ, c.v, got, c.want)
		}
	}
}

func TestSplitClientHello(t *testing.T) {
	var flows []analysis.FlowRecord
	an := analyzer(t, &flows)
	c := newConv(t, 8443) // not a TLS port: detection by sniffing must stick
	rec := record(recHandshake, 0x0301, browserHello(1216))
	f1, f2 := c.frame(true, rec[:1400]), c.frame(true, rec[1400:])

	res := an.Process(parsertest.Packet(t, f1))
	if res == nil || res.Info != "ClientHello (continues)" || res.Confidence != 90 {
		t.Fatalf("first segment: %+v", res)
	}
	if r := an.Process(parsertest.Packet(t, f1)); r == nil || r.Info != "ClientHello (continues)" { // retransmission
		t.Fatalf("retransmission: %+v", r)
	}
	res = an.Process(parsertest.Packet(t, f2))
	d := detail(t, res)
	if !d.Reassembled || d.ClientHello == nil || d.ClientHello.Fingerprint != browserFP {
		t.Fatalf("second segment: %+v %+v", res, d.ClientHello)
	}
	parsertest.WantHints(t, res, cliMAC.String(), "domain=pacs.example", "fingerprint="+browserFP)

	rows := testutil.Tshark(t, pcap(t, f1, f2), "frame.number", "tls.handshake.extensions_server_name")
	if len(rows) != 2 || rows[1][0] != "2" || rows[1][1] != "pacs.example" { // reassembled at frame 2
		t.Errorf("tshark reassembly: %v", rows)
	}
}

func TestGapDecodesPartialHello(t *testing.T) {
	an := analyzer(t, nil)
	c := newConv(t, 443)
	rec := record(recHandshake, 0x0301, browserHello(1216))
	an.Process(parsertest.Packet(t, c.frame(true, rec[:1000])))
	c.skip(true, len(rec)-1000)
	res := an.Process(parsertest.Packet(t, c.frame(true, record(recAppData, 0x0303, make([]byte, 40)))))
	d := detail(t, res)
	if !d.Partial || d.ClientHello == nil || d.ClientHello.SNI != "pacs.example" || d.ClientHello.Fingerprint != "" {
		t.Fatalf("%+v %+v", d, d.ClientHello)
	}
	parsertest.NoHint(t, res, "fingerprint")
	parsertest.WantHints(t, res, cliMAC.String(), "domain=pacs.example")
}

func TestTruncatedFrame(t *testing.T) {
	an := analyzer(t, nil)
	c := newConv(t, 443)
	pk := parsertest.Packet(t, c.frame(true, record(recHandshake, 0x0301, browserHello(32))[:120]))
	pk.Truncated = true // ERSPAN T bit
	res := an.Process(pk)
	d := detail(t, res)
	if !res.Partial || !d.Partial || d.ClientHello == nil || d.ClientHello.Fingerprint != "" || d.ClientHello.SNI != "pacs.example" {
		t.Fatalf("%+v %+v", res, d.ClientHello)
	}
}

func selfSigned(t *testing.T, tmpl *x509.Certificate) ([]byte, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func deviceCert(t *testing.T) []byte {
	der, _ := selfSigned(t, &x509.Certificate{SerialNumber: big.NewInt(7),
		Subject:   pkix.Name{CommonName: "INFUSION-PUMP-42", Organization: []string{"Acme Medical"}, SerialNumber: "AM1234567"},
		DNSNames:  []string{"pump42.ward3.hospital.example", "*.wild.example"},
		NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(1_900_000_000, 0)})
	return der
}

func TestTLS12ServerFlight(t *testing.T) {
	var flows []analysis.FlowRecord
	an := analyzer(t, &flows)
	c := newConv(t, 443)
	der := deviceCert(t)
	frames := [][]byte{c.frame(true, record(recHandshake, 0x0301, browserHello(32)))}
	flight := cat(record(recHandshake, 0x0303, cat(serverHello(nil, 0xc02b, ext(0xff01, []byte{0})),
		hsMsg(hsCertificate, vec24(vec24(der))))), record(recHandshake, 0x0303, hsMsg(14, nil)))
	cut := len(flight) - 100 // inside the certificate
	frames = append(frames, c.frame(false, flight[:cut]), c.frame(false, flight[cut:]))
	frames = append(frames, c.frame(true, cat(record(recHandshake, 0x0303, hsMsg(16, vec8(make([]byte, 65)))),
		record(recCCS, 0x0303, []byte{1}), record(recHandshake, 0x0303, make([]byte, 40)))))
	frames = append(frames, c.frame(true, record(recAppData, 0x0303, make([]byte, 100))))

	var results []*analysis.Result
	for _, f := range frames {
		results = append(results, an.Process(parsertest.Packet(t, f)))
	}
	parsertest.Equal(t, "server seg 1", results[1].Info, "ServerHello TLS 1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, Certificate (continues)")
	parsertest.WantHints(t, results[1], srvMAC.String(), "service=https")
	parsertest.Equal(t, "server seg 2", results[2].Info, "Certificate CN=INFUSION-PUMP-42, ServerHelloDone")
	parsertest.WantHints(t, results[2], srvMAC.String(), "hostname=pump42.ward3.hospital.example",
		"device_name=INFUSION-PUMP-42", "serial=AM1234567", "vendor=Acme Medical")
	for _, h := range results[2].Hints {
		if strings.Contains(h.Value, "wild") {
			t.Errorf("wildcard SAN became a hint: %+v", h)
		}
	}
	cd := detail(t, results[2]).Certificate
	if cd == nil || !cd.SelfSigned || cd.Chain != 1 || cd.SubjectSerial != "AM1234567" || len(cd.DNSNames) != 2 {
		t.Errorf("cert detail %+v", cd)
	}
	parsertest.Equal(t, "client finish", results[3].Info, "ClientKeyExchange")
	parsertest.Equal(t, "app data", results[4].Info, "encrypted")
	if !detail(t, results[4]).Encrypted {
		t.Error("app data not marked encrypted")
	}
	an.Close()
	if len(flows) == 0 {
		t.Fatal("no flow record")
	}
	fl := flows[len(flows)-1]
	if fl.App != "tls" || fl.Matched != 1 || fl.Summary["TLS 1.2"] != 1 || fl.Summary["sni:pacs.example"] != 1 {
		t.Errorf("flow %+v", fl)
	}

	rows := testutil.Tshark(t, pcap(t, frames...), "frame.number", "x509ce.dNSName", "x509sat.printableString", "x509sat.PrintableString")
	if r := rows[2]; r[0] != "3" || r[1] != "pump42.ward3.hospital.example,*.wild.example" ||
		!strings.Contains(r[2], "INFUSION-PUMP-42") || !strings.Contains(r[2], "Acme Medical") || !strings.Contains(r[3], "AM1234567") {
		t.Errorf("tshark: %v", rows)
	}
}

func TestTLS13(t *testing.T) {
	var flows []analysis.FlowRecord
	an := analyzer(t, &flows)
	c := newConv(t, 2762)
	an.Process(parsertest.Packet(t, c.frame(true, record(recHandshake, 0x0301, browserHello(32)))))
	hrr, _ := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	res := an.Process(parsertest.Packet(t, c.frame(false, record(recHandshake, 0x0303,
		serverHello(hrr, 0x1301, ext(extSupportedVersions, u16(0x0304)))))))
	parsertest.Equal(t, "hrr", res.Info, "ServerHello HelloRetryRequest")
	an.Process(parsertest.Packet(t, c.frame(true, record(recHandshake, 0x0303, browserHello(32)))))
	res = an.Process(parsertest.Packet(t, c.frame(false, cat(
		record(recHandshake, 0x0303, serverHello(nil, 0x1301, ext(extSupportedVersions, u16(0x0304)), alpn("h2"))),
		record(recCCS, 0x0303, []byte{1}), record(recAppData, 0x0303, make([]byte, 200))))))
	d := detail(t, res)
	parsertest.Equal(t, "info", res.Info, "ServerHello TLS 1.3 TLS_AES_128_GCM_SHA256")
	parsertest.Equal(t, "records", d.Records, []string{"Handshake", "ChangeCipherSpec"})
	parsertest.Equal(t, "alpn", d.ServerHello.ALPN, "h2")
	parsertest.WantHints(t, res, srvMAC.String(), "service=dicom-tls")
	res = an.Process(parsertest.Packet(t, c.frame(false, make([]byte, 300)))) // mid-record continuation
	parsertest.Equal(t, "continuation", res.Info, "encrypted")
	an.Close()
	fl := flows[len(flows)-1]
	if fl.Matched != 2 || fl.Summary["TLS 1.3"] != 1 || fl.Summary["HelloRetryRequest"] != 1 {
		t.Errorf("flow %+v", fl)
	}
}

func TestAlertOutcome(t *testing.T) {
	var flows []analysis.FlowRecord
	an := analyzer(t, &flows)
	c := newConv(t, 443)
	ch := c.frame(true, record(recHandshake, 0x0301, browserHello(32)))
	an.Process(parsertest.Packet(t, ch))
	fr := c.frame(false, record(recAlert, 0x0303, []byte{2, 40}))
	res := an.Process(parsertest.Packet(t, fr))
	parsertest.Equal(t, "info", res.Info, "Alert fatal handshake_failure")
	an.Close()
	if fl := flows[len(flows)-1]; fl.Matched != 1 || fl.Summary["alert handshake_failure"] != 1 {
		t.Errorf("flow %+v", fl)
	}
	rows := testutil.Tshark(t, pcap(t, ch, fr), "frame.number", "tls.alert_message.desc")
	if len(rows) != 2 || rows[1][0] != "2" || rows[1][1] != "40" {
		t.Errorf("tshark alert: %v", rows)
	}
}

func TestCertificateHeuristics(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Acme IDevID CA", Organization: []string{"Acme Devices Inc"}},
		IsCA: true, BasicConstraintsValid: true, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(2_000_000_000, 0)}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issue := func(subj pkix.Name) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: subj,
			NotBefore: time.Unix(0, 0), NotAfter: time.Unix(2_000_000_000, 0)}, ca, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	subj := analysis.AssetRef{MAC: "02:00:00:00:00:99"}

	res := &analysis.Result{}
	certHints(res, subj, issue(pkix.Name{CommonName: "AX-200", SerialNumber: "PID:AX-200 SN:FOC1234X"}))
	parsertest.WantHints(t, res, "", "serial=PID:AX-200 SN:FOC1234X", "vendor=Acme Devices Inc", "device_name=AX-200")

	ev := &analysis.Result{}
	certHints(ev, subj, issue(pkix.Name{CommonName: "www.bank.example", Organization: []string{"Bank"}, SerialNumber: "HRB 12345",
		ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 15}, Value: "Private Organization"}}}))
	parsertest.NoHint(t, ev, "serial")
	parsertest.NoHint(t, ev, "vendor")
	parsertest.WantHints(t, ev, "", "hostname=www.bank.example")

	// A CA-issued server certificate without a subject serial says nothing about the vendor.
	plain := &analysis.Result{}
	certHints(plain, subj, issue(pkix.Name{CommonName: "intranet", Organization: []string{"Hospital"}}))
	parsertest.NoHint(t, plain, "vendor")
}

func TestNotTLS(t *testing.T) {
	p := New()
	for _, b := range [][]byte{[]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), {0x16, 0x03, 0x05, 0, 4, 1, 0, 0, 0}, {0x17, 0x02, 0x03, 0, 1, 0}} {
		pk := &analysis.Packet{Transport: analysis.TransportTCP, SrcPort: 51000, DstPort: 443, Payload: b, L4Len: len(b)}
		if s := p.Sniff(pk); s != 0 {
			t.Errorf("sniff %q = %d", b, s)
		}
		if _, err := p.Parse(pk); err == nil {
			t.Errorf("parsed %q", b)
		}
	}
	// Joining an established session mid-stream: a record header labels it.
	an := analyzer(t, nil)
	c := newConv(t, 443)
	res := an.Process(parsertest.Packet(t, c.frame(false, record(recAppData, 0x0303, make([]byte, 64)))))
	if res == nil || res.Info != "encrypted" || res.Confidence != 70 {
		t.Fatalf("mid-stream: %+v", res)
	}
}

func TestHostileStringsSanitised(t *testing.T) {
	c := newConv(t, 443)
	res := parsertest.Parse(t, New(), c.frame(true, record(recHandshake, 0x0301, clientHello([]uint16{0x1301},
		sni("evil\x1b[2J.example"), alpn("h2\x00\x07")))))
	h := detail(t, res).ClientHello
	if strings.ContainsAny(h.SNI+strings.Join(h.ALPN, "")+res.Info, "\x1b\x00\x07") {
		t.Fatalf("control characters survived: %q %q %q", h.SNI, h.ALPN, res.Info)
	}
}
