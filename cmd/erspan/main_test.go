package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"erspan-generator/internal/config"
	"erspan-generator/internal/erspan"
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
