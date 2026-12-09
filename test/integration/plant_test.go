// Package integration holds the generator for the crafted multi-protocol
// capture that linux-test.sh replays through the live veth topology.
package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/testutil"
)

// The plant. linux-test.sh asserts on these names and values.
var (
	switchMAC    = mac("00:00:0c:aa:00:01") // Cisco OUI; LLDP sys-name plant-sw1
	scadaMAC     = mac("00:00:0c:00:00:01")
	dnsMAC       = mac("00:50:56:00:00:53")
	plcMAC       = mac("00:80:f4:00:00:02") // Modbus device ID: BMX P34 2020
	historianMAC = mac("00:50:56:00:00:10") // TLS server, cert O=Acme Historian
	monitorMAC   = mac("00:09:fb:00:00:01") // HL7 sender: IntelliVue
	ehrMAC       = mac("00:50:56:00:00:02")

	scadaIP, dnsIP, plcIP, historianIP = ip("10.0.0.1"), ip("10.0.0.53"), ip("10.0.0.20"), ip("10.0.0.80")
	monitorIP, ehrIP                   = ip("10.20.0.5"), ip("10.30.0.9")
)

func mac(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }
func ip(s string) net.IP            { return net.ParseIP(s) }

type msg struct {
	fromClient bool
	b          []byte
}

type endpoint struct {
	mac  net.HardwareAddr
	ip   net.IP
	port uint16
}

// tcpConv is a TCP connection: three-way handshake, then each message in
// segments small enough to cross the veth without truncation.
func tcpConv(t *testing.T, c, s endpoint, msgs ...msg) [][]byte {
	cseq, sseq := uint32(1000), uint32(5000)
	seg := func(fromClient, syn, ack bool, p []byte) []byte {
		f := testutil.Frame{Proto: "tcp", TCPSyn: syn, TCPAck: ack, Payload: p,
			SrcMAC: c.mac, DstMAC: s.mac, SrcIP: c.ip, DstIP: s.ip, SrcPort: c.port, DstPort: s.port, Seq: cseq, Ack: sseq}
		if !fromClient {
			f.SrcMAC, f.DstMAC, f.SrcIP, f.DstIP, f.SrcPort, f.DstPort, f.Seq, f.Ack = s.mac, c.mac, s.ip, c.ip, s.port, c.port, sseq, cseq
		}
		return f.Build(t)
	}
	out := [][]byte{seg(true, true, false, nil)}
	cseq++
	out = append(out, seg(false, true, true, nil))
	sseq++
	out = append(out, seg(true, false, true, nil))
	for _, m := range msgs {
		for chunk := range slices.Chunk(m.b, 1000) {
			out = append(out, seg(m.fromClient, false, true, chunk))
			if m.fromClient {
				cseq += uint32(len(chunk))
			} else {
				sseq += uint32(len(chunk))
			}
		}
	}
	return out
}

// recorder logs what one side of a pipe writes, in order.
type recorder struct {
	net.Conn
	client bool
	mu     *sync.Mutex
	log    *[]msg
}

func (r recorder) Write(b []byte) (int, error) {
	r.mu.Lock()
	*r.log = append(*r.log, msg{r.client, slices.Clone(b)})
	r.mu.Unlock()
	return r.Conn.Write(b)
}

// tlsHandshake runs a real crypto/tls 1.2 handshake (so the certificate is
// in the clear) plus one application record, and returns the wire bytes.
func tlsHandshake(t *testing.T) []msg {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{"historian.example"},
		Subject:   pkix.Name{CommonName: "historian.example", Organization: []string{"Acme Historian"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var log []msg
	cp, sp := net.Pipe()
	defer cp.Close()
	defer sp.Close()
	cli := tls.Client(recorder{cp, true, &mu, &log}, &tls.Config{ServerName: "historian.example",
		InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	srv := tls.Server(recorder{sp, false, &mu, &log}, &tls.Config{MaxVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"http/1.1"}})
	var wg sync.WaitGroup
	var serr error
	wg.Go(func() {
		if serr = srv.Handshake(); serr == nil {
			_, serr = srv.Read(make([]byte, 4))
		}
	})
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if serr != nil {
		t.Fatal(serr)
	}
	return log
}

func lldpFrame(t *testing.T) []byte {
	tlv := func(typ int, v ...byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(typ)<<9|uint16(len(v))), v...)
	}
	p := slices.Concat(tlv(1, append([]byte{4}, switchMAC...)...), tlv(2, append([]byte{5}, "Gi1/0/1"...)...),
		tlv(3, 0, 120), tlv(5, []byte("plant-sw1")...), tlv(6, []byte("Cisco IOS Software, C2960X")...), tlv(0))
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{},
		&layers.Ethernet{SrcMAC: switchMAC, DstMAC: mac("01:80:c2:00:00:0e"), EthernetType: layers.EthernetTypeLinkLayerDiscovery},
		gopacket.Payload(p)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func dnsMsg(t *testing.T, resp bool) []byte {
	m := &layers.DNS{ID: 9, QR: resp, Questions: []layers.DNSQuestion{{Name: []byte("historian.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if resp {
		m.Answers = []layers.DNSResourceRecord{{Name: []byte("historian.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: historianIP}}
	}
	b := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func plant(t *testing.T) [][]byte {
	mbap := func(pdu ...byte) []byte { return append([]byte{0, 1, 0, 0, 0, byte(1 + len(pdu)), 1}, pdu...) }
	devID := []byte{43, 14, 1, 0x81, 0, 0, 3}
	for i, v := range []string{"Schneider Electric", "BMX P34 2020", "v2.70"} {
		devID = append(append(devID, byte(i), byte(len(v))), v...)
	}
	mllp := func(segs ...string) []byte { return []byte("\x0b" + strings.Join(segs, "\r") + "\r\x1c\r") }

	frames := [][]byte{
		lldpFrame(t),
		testutil.Frame{SrcMAC: scadaMAC, DstMAC: dnsMAC, SrcIP: scadaIP, DstIP: dnsIP, Proto: "udp", SrcPort: 40000, DstPort: 53, Payload: dnsMsg(t, false)}.Build(t),
		testutil.Frame{SrcMAC: dnsMAC, DstMAC: scadaMAC, SrcIP: dnsIP, DstIP: scadaIP, Proto: "udp", SrcPort: 53, DstPort: 40000, Payload: dnsMsg(t, true)}.Build(t),
	}
	frames = append(frames, tcpConv(t, endpoint{scadaMAC, scadaIP, 50000}, endpoint{plcMAC, plcIP, 502},
		msg{true, mbap(43, 14, 1, 0)}, msg{false, mbap(devID...)})...)
	frames = append(frames, tcpConv(t, endpoint{scadaMAC, scadaIP, 50001}, endpoint{historianMAC, historianIP, 443}, tlsHandshake(t)...)...)
	frames = append(frames, tcpConv(t, endpoint{monitorMAC, monitorIP, 50123}, endpoint{ehrMAC, ehrIP, 2575},
		msg{true, mllp(`MSH|^~\&|IntelliVue|ICU|EPIC|GENHOSP|20260101120000||ORU^R01^ORU_R01|MSG0001|P|2.6`,
			`SFT|Philips Medical Systems|M.00.03|IntelliVue Information Center|IIC-BIN-42`, `OBX|1|NM|8867-4^Heart rate^LN||72|/min`)},
		msg{false, mllp(`MSH|^~\&|EPIC|GENHOSP|IntelliVue|ICU|20260101120001||ACK^R01|ACK0001|P|2.6`, `MSA|AA|MSG0001`)})...)
	return frames
}

// TestWritePlantPcap writes the plant capture to $ERSPAN_PLANT_PCAP (for
// linux-test.sh), or to a temp dir, and checks with tshark (when installed)
// that every protocol in it dissects.
func TestWritePlantPcap(t *testing.T) {
	path := os.Getenv("ERSPAN_PLANT_PCAP")
	if path == "" {
		path = filepath.Join(t.TempDir(), "plant.pcap")
	}
	frames := plant(t)
	testutil.WritePcap(t, path, frames...)
	counts := map[string]int{}
	for _, row := range testutil.Tshark(t, path, "frame.protocols") {
		for p := range strings.SplitSeq(row[0], ":") {
			counts[p]++
		}
	}
	for p, min := range map[string]int{"lldp": 1, "dns": 2, "mbtcp": 2, "tls": 4, "hl7": 2} {
		if counts[p] < min {
			t.Errorf("tshark: %d %s frames, want >= %d (%v)", counts[p], p, min, counts)
		}
	}
	if counts["eth"] != len(frames) {
		t.Errorf("tshark read %d frames, wrote %d", counts["eth"], len(frames))
	}
}
