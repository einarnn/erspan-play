package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/assets"
	"erspan-generator/internal/config"
	"erspan-generator/internal/erspan"
	"erspan-generator/internal/macfilter"
	"erspan-generator/internal/receiver"
	"erspan-generator/internal/testutil"
)

func TestConfigArg(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-c", "a.yaml"}, "a.yaml"},
		{[]string{"-i", "eth0", "--config=b.yaml"}, "b.yaml"},
		{[]string{"--config", "c.yaml"}, "c.yaml"},
		{[]string{"-i", "c"}, ""},
		{nil, ""},
	} {
		if got := configArg(c.args); got != c.want {
			t.Errorf("%v: got %q want %q", c.args, got, c.want)
		}
	}
}

func TestFlagsOverrideConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	base := config.Default()
	base.Send.Interface, base.Send.Destination, base.Send.SessionID = "eth0", "192.0.2.1", 5
	base.Send.Filter = "tcp"
	if err := config.Save(path, base); err != nil {
		t.Fatal(err)
	}
	c, _, err := parseSend([]string{"-c", path, "--session-id", "9", "-6", "--oversize", "fragment", "--promisc=false"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	s := c.Send
	if s.Interface != "eth0" || s.Filter != "tcp" || s.SessionID != 9 || s.Family != "6" ||
		s.Oversize != config.OversizeFragment || s.Promiscuous || c.Mode != config.ModeSend {
		t.Fatalf("merged: %+v", c)
	}
	if _, _, err := parseSend([]string{"-4", "-6"}, &bytes.Buffer{}); err == nil {
		t.Fatal("want -4/-6 conflict error")
	}
	if _, _, err := parseSend([]string{"stray"}, &bytes.Buffer{}); err == nil {
		t.Fatal("want stray-argument error")
	}
}

func erspanPcap(t *testing.T) string {
	in := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "tcp", SrcPort: 1234, DstPort: 22, TCPSyn: true}.Build(t)
	var frames [][]byte
	for i := 0; i < 3; i++ {
		b := make([]byte, erspan.Overhead+len(in))
		erspan.Header{Seq: uint32(i), SessionID: 7}.Put(b)
		copy(b[erspan.Overhead:], in)
		frames = append(frames, testutil.WrapOuter(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), b))
	}
	path := filepath.Join(t.TempDir(), "e.pcap")
	testutil.WritePcap(t, path, frames...)
	return path
}

func TestRecvJSON(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"recv", "-r", erspanPcap(t), "--json", "--stats-interval=0"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 JSON lines, got %q", out.String())
	}
	var r receiver.Record
	if err := json.Unmarshal([]byte(lines[2]), &r); err != nil || r.Seq != 2 || r.SessionID != 7 || r.TCPFlags != "S" || r.DstPort != 22 {
		t.Fatalf("record %+v (%v)", r, err)
	}
	if !strings.Contains(errOut.String(), "final: received=3 decoded=3") {
		t.Fatalf("stderr: %s", errOut.String())
	}
}

func TestRecvText(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"recv", "-r", erspanPcap(t), "--columns", "seq,protocol,dst_port", "--stats-interval=0"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	want := "SEQ        PROTO  DPORT\n0          TCP    22\n1          TCP    22\n2          TCP    22\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestErrors(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"send", "-i", "lo0"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "destination is required") {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	errOut.Reset()
	if code := run([]string{"recv", "-r", filepath.Join(t.TempDir(), "missing.pcap")}, &out, &errOut); code != 1 {
		t.Fatalf("missing file: exit %d", code)
	}
	if code := run([]string{"recv", "--columns", "bogus", "-r", erspanPcap(t)}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "bogus") {
		t.Fatalf("bad column: exit %d %s", code, errOut.String())
	}
	if code := run([]string{"frobnicate"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown command: exit %d", code)
	}
	if code := run([]string{"recv", "-h"}, &out, &errOut); code != 0 {
		t.Fatalf("help: exit %d", code)
	}
}

func TestRecvWritePcap(t *testing.T) {
	w := filepath.Join(t.TempDir(), "inner.pcap")
	var out, errOut bytes.Buffer
	if code := run([]string{"recv", "-r", erspanPcap(t), "-w", w, "--stats-interval=0"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if fi, err := os.Stat(w); err != nil || fi.Size() < 100 {
		t.Fatalf("pcap not written: %v", err)
	}
	rows := testutil.Tshark(t, w, "tcp.dstport")
	if len(rows) != 3 || rows[0][0] != "22" {
		t.Fatalf("tshark rows %v", rows)
	}
}

var (
	scadaMAC = net.HardwareAddr{0x00, 0x00, 0x0c, 0x00, 0x00, 0x01} // Cisco OUI
	plcMAC   = net.HardwareAddr{0x00, 0x80, 0xf4, 0x00, 0x00, 0x02} // Schneider OUI
	dnsMAC   = net.HardwareAddr{0x00, 0x50, 0x56, 0x00, 0x00, 0x53}
)

func dnsMsg(t *testing.T, resp bool) []byte {
	m := &layers.DNS{ID: 9, QR: resp, Questions: []layers.DNSQuestion{{Name: []byte("historian.plant.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if resp {
		m.Answers = []layers.DNSResourceRecord{{Name: []byte("historian.plant.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: net.IP{10, 0, 0, 99}}}
	}
	b := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// mbap builds a Modbus/TCP ADU.
func mbap(unit byte, pdu ...byte) []byte {
	return append([]byte{0, 1, 0, 0, 0, byte(1 + len(pdu)), unit}, pdu...)
}

func deviceID() []byte {
	pdu := []byte{43, 14, 1, 0x81, 0, 0, 3}
	for i, v := range []string{"Schneider Electric", "BMX P34 2020", "v2.70"} {
		pdu = append(append(pdu, byte(i), byte(len(v))), v...)
	}
	return mbap(1, pdu...)
}

// plantPcap is a small multi-protocol capture: a DNS exchange and a Modbus
// Read Device Identification exchange, ERSPAN-encapsulated.
func plantPcap(t *testing.T) string {
	scada, plc, dns := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.20"), net.ParseIP("10.0.0.53")
	inner := []testutil.Frame{
		{SrcMAC: scadaMAC, DstMAC: dnsMAC, SrcIP: scada, DstIP: dns, Proto: "udp", SrcPort: 40000, DstPort: 53, Payload: dnsMsg(t, false)},
		{SrcMAC: dnsMAC, DstMAC: scadaMAC, SrcIP: dns, DstIP: scada, Proto: "udp", SrcPort: 53, DstPort: 40000, Payload: dnsMsg(t, true)},
		{SrcMAC: scadaMAC, DstMAC: plcMAC, SrcIP: scada, DstIP: plc, Proto: "tcp", SrcPort: 50000, DstPort: 502, TCPAck: true, Seq: 1, Payload: mbap(1, 43, 14, 1, 0)},
		{SrcMAC: plcMAC, DstMAC: scadaMAC, SrcIP: plc, DstIP: scada, Proto: "tcp", SrcPort: 502, DstPort: 50000, TCPAck: true, Seq: 1, Payload: deviceID()},
	}
	var frames [][]byte
	for i, f := range inner {
		in := f.Build(t)
		b := make([]byte, erspan.Overhead+len(in))
		erspan.Header{Seq: uint32(i), SessionID: 7}.Put(b)
		copy(b[erspan.Overhead:], in)
		frames = append(frames, testutil.WrapOuter(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), b))
	}
	path := filepath.Join(t.TempDir(), "plant.pcap")
	testutil.WritePcap(t, path, frames...)
	return path
}

func recv(t *testing.T, args ...string) (string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(append([]string{"recv", "--stats-interval=0"}, args...), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	return out.String(), errOut.String()
}

func TestRecvAnalysisJSON(t *testing.T) {
	out, _ := recv(t, "-r", plantPcap(t), "--json", "--output", "packets,flows,assets")
	kinds := map[string]int{}
	var plc assetLine
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var k struct{ Kind string }
		if err := json.Unmarshal([]byte(line), &k); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		kinds[k.Kind]++
		if k.Kind == "asset" && strings.Contains(line, plcMAC.String()) {
			_ = json.Unmarshal([]byte(line), &plc)
		}
	}
	if kinds["packet"] != 4 || kinds["flow"] != 2 || kinds["asset"] != 3 || len(kinds) != 3 {
		t.Fatalf("kinds %v\n%s", kinds, out)
	}
	if plc.Best("model") != "BMX P34 2020" || plc.Best("firmware_version") != "v2.70" || plc.Sub != "" {
		t.Fatalf("plc asset %+v", plc.Asset)
	}
}

func TestRecvAnalysisText(t *testing.T) {
	out, _ := recv(t, "-r", plantPcap(t), "--output", "flows,assets", "--app", "modbus")
	if strings.Contains(out, "SEQ") || strings.Contains(out, "app=dns") || !strings.Contains(out, "FLOW end tcp 10.0.0.1:50000 > 10.0.0.20:502 app=modbus pkts=1/1") ||
		!strings.Contains(out, "txn=1/0/0") {
		t.Fatalf("flows:\n%s", out)
	}
	for _, want := range []string{"ASSET", plcMAC.String(), "BMX P34 2020", "modbus-server", scadaMAC.String(), "Cisco Systems, Inc"} {
		if !strings.Contains(out, want) {
			t.Errorf("asset table lacks %q:\n%s", want, out)
		}
	}
}

func TestRecvAnalysisFiles(t *testing.T) {
	dir := t.TempDir()
	af, ff := filepath.Join(dir, "assets.json"), filepath.Join(dir, "flows.jsonl")
	out, _ := recv(t, "-r", plantPcap(t), "--assets", af, "--flows", ff, "--app", "dns", "--columns", "seq,app")
	if out != "SEQ        APP\n0          dns\n1          dns\n" {
		t.Fatalf("packets filtered by --app:\n%s", out)
	}
	var as []assets.Asset
	if b, err := os.ReadFile(af); err != nil || json.Unmarshal(b, &as) != nil || len(as) != 3 {
		t.Fatalf("assets file: %v %d", err, len(as))
	}
	b, _ := os.ReadFile(ff)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var f analysis.FlowRecord
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &f) != nil || f.Event != "end" { // files ignore --app
		t.Fatalf("flows file:\n%s", b)
	}
}

func TestRecvPortsAndSniff(t *testing.T) {
	out, _ := recv(t, "-r", plantPcap(t), "--port", "modbus=1502", "--no-sniff", "--columns", "dst_port,app")
	if strings.Contains(out, "modbus") || !strings.Contains(out, "dns") {
		t.Fatalf("modbus still detected on 502:\n%s", out)
	}
	c, _, err := parseRecv([]string{"--pii", "--values", "--port", "dicom=104", "--port", "dicom=4242", "--port", "hl7=2575"}, &bytes.Buffer{})
	if err != nil || !c.Analysis.PII || !c.Analysis.Values || fmt.Sprint(c.Analysis.Ports) != "map[dicom:[104 4242] hl7:[2575]]" {
		t.Fatalf("%v %+v", err, c.Analysis)
	}
	c, _, _ = parseRecv([]string{"--no-analysis"}, &bytes.Buffer{})
	if c.Analysis.Enabled {
		t.Fatal("--no-analysis ignored")
	}
}

func TestRecvAnalysisFlagErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--output", "bogus"}, {"--output", ""}, {"--app", "nope"}, {"--no-analysis", "--output", "assets"},
		{"--no-analysis", "--flows", "x"}, {"--port", "dicom=abc"}, {"--port", "nope=1"}, {"--port", "dicom"},
	} {
		var out, errOut bytes.Buffer
		if code := run(append([]string{"recv", "-r", "x.pcap"}, args...), &out, &errOut); code == 0 {
			t.Errorf("%v: accepted", args)
		}
	}
}

// TestMain keeps the per-user MAC exclusion file, which recv creates on
// first use, out of the real home directory.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "erspan-home")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	os.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	os.Unsetenv("SUDO_USER")
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

func TestRecvMACExclusions(t *testing.T) {
	recv(t, "-r", plantPcap(t), "--output", "assets")
	if b, err := os.ReadFile(macfilter.DefaultPath()); err != nil || string(b) != macfilter.Seed ||
		!strings.HasPrefix(macfilter.DefaultPath(), os.Getenv("HOME")) {
		t.Fatalf("default file %s: %v %q", macfilter.DefaultPath(), err, b)
	}
	own := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(own, []byte("00:80:F4:*\n"), 0o644)
	out, _ := recv(t, "-r", plantPcap(t), "--json", "--output", "packets,assets", "--mac-exclude", own)
	if strings.Count(out, `"kind":"asset"`) != 2 || strings.Contains(out, `"kind":"asset","key":"`+plcMAC.String()) ||
		strings.Count(out, `"kind":"packet"`) != 4 {
		t.Fatalf("PLC not excluded from the inventory only:\n%s", out)
	}
	var errOut bytes.Buffer
	if code := run([]string{"recv", "-r", "x.pcap", "--no-analysis", "--mac-exclude", own}, &bytes.Buffer{}, &errOut); code == 0 {
		t.Error("--mac-exclude accepted with --no-analysis")
	}
}
