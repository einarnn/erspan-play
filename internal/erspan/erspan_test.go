package erspan

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"

	"erspan-generator/internal/testutil"
)

func TestPutGolden(t *testing.T) {
	h := Header{Seq: 0x01020304, VLAN: 100, COS: 5, Encap: EncapTagPreserved, Truncated: true, SessionID: 513, Index: 0xABCDE}
	b := make([]byte, Overhead)
	h.Put(b)
	want := []byte{
		0x10, 0x00, 0x88, 0xBE, 0x01, 0x02, 0x03, 0x04, // GRE, S bit, seq
		0x10, 0x64, 0xBE, 0x01, 0x00, 0x0A, 0xBC, 0xDE, // ERSPAN II
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("got  % x\nwant % x", b, want)
	}
}

func TestPutMasksOutOfRange(t *testing.T) {
	b := make([]byte, Overhead)
	Header{VLAN: 0xFFFF, COS: 0xFF, Encap: 0xFF, SessionID: 0xFFFF, Index: 0xFFFFFFFF}.Put(b)
	h, _, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.VLAN != MaxVLAN || h.COS != 7 || h.Encap != 3 || h.SessionID != MaxSessionID || h.Index != MaxIndex || h.Truncated {
		t.Fatalf("masking wrong: %+v", h)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, h := range []Header{
		{},
		{Seq: 0xFFFFFFFF, VLAN: 4095, COS: 7, Encap: EncapTagPreserved, Truncated: true, SessionID: 1023, Index: MaxIndex},
		{Seq: 42, VLAN: 1, COS: 0, Encap: EncapUntagged, SessionID: 1, Index: 7},
	} {
		b := make([]byte, Overhead+3)
		h.Put(b)
		copy(b[Overhead:], "abc")
		got, inner, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if got != h || string(inner) != "abc" {
			t.Fatalf("round trip: got %+v %q, want %+v", got, inner, h)
		}
	}
}

func TestParseOptionalGREFields(t *testing.T) {
	// C and K bits set: checksum+reserved and key precede the sequence number.
	b := []byte{0xB0, 0x00, 0x88, 0xBE, 0, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 9,
		0x10, 0x00, 0x00, 0x05, 0, 0, 0, 0}
	h, _, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.Seq != 9 || h.SessionID != 5 {
		t.Fatalf("got %+v", h)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]struct {
		b    []byte
		want error
	}{
		"short":       {[]byte{0x10, 0x00}, ErrShort},
		"wrong proto": {[]byte{0x00, 0x00, 0x08, 0x00, 1, 2, 3, 4}, ErrNotERSPAN},
		"gre ver 1":   {[]byte{0x10, 0x01, 0x88, 0xBE}, ErrNotERSPAN},
		"type I":      {[]byte{0x00, 0x00, 0x88, 0xBE, 0, 0, 0, 0}, ErrUnsupported},
		"ver 2":       {[]byte{0x10, 0x00, 0x88, 0xBE, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0}, ErrUnsupported},
		"truncated":   {[]byte{0x10, 0x00, 0x88, 0xBE, 0, 0, 0, 0, 0x10, 0}, ErrShort},
	}
	for name, c := range cases {
		if _, _, err := Parse(c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", name, err, c.want)
		}
	}
}

func TestHeaderFor(t *testing.T) {
	untagged := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1, DstPort: 2}.Build(t)
	tagged := testutil.Frame{VLAN: 300, PCP: 6, SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1, DstPort: 2}.Build(t)
	if h := HeaderFor(untagged, 1, 2, 3, false); h.VLAN != 0 || h.COS != 0 || h.Encap != EncapUntagged {
		t.Fatalf("untagged: %+v", h)
	}
	if h := HeaderFor(tagged, 1, 2, 3, true); h.VLAN != 300 || h.COS != 6 || h.Encap != EncapTagPreserved || !h.Truncated {
		t.Fatalf("tagged: %+v", h)
	}
}

// TestTsharkConformance checks that Wireshark's dissector decodes every field
// exactly as encoded, over IPv4 and IPv6 outer headers.
func TestTsharkConformance(t *testing.T) {
	inner := testutil.Frame{VLAN: 300, PCP: 6, SrcIP: net.ParseIP("10.1.1.1"), DstIP: net.ParseIP("10.2.2.2"),
		Proto: "tcp", SrcPort: 1234, DstPort: 80, TCPSyn: true}.Build(t)
	h := Header{Seq: 77, VLAN: 300, COS: 6, Encap: EncapTagPreserved, Truncated: true, SessionID: 999, Index: 0x12345}
	gre := make([]byte, Overhead+len(inner))
	h.Put(gre)
	copy(gre[Overhead:], inner)

	path := filepath.Join(t.TempDir(), "conf.pcap")
	testutil.WritePcap(t, path,
		testutil.WrapOuter(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), gre),
		testutil.WrapOuter(t, net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), gre))

	fields := []string{"gre.sequence_number", "erspan.version", "erspan.vlan", "erspan.cos", "erspan.encap",
		"erspan.truncated", "erspan.spanid", "erspan.index", "eth.src", "vlan.id", "ip.src", "tcp.dstport"}
	rows := testutil.Tshark(t, path, fields...)
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %d: %v", len(rows), rows)
	}
	want := []string{"77", "1", "300", "6", "3", "1", "999", fmt.Sprint(0x12345),
		"02:00:00:00:00:0a,02:00:00:00:00:0a", "300", "", "80"}
	for i, row := range rows {
		for j, f := range fields {
			w := want[j]
			if f == "ip.src" {
				// IPv4 outer: outer+inner; IPv6 outer: inner only.
				w = map[int]string{0: "192.0.2.1,10.1.1.1", 1: "10.1.1.1"}[i]
			}
			if j >= len(row) || row[j] != w {
				t.Errorf("packet %d field %s: got %q want %q (row %v)", i, f, safe(row, j), w, row)
			}
		}
	}
}

func safe(r []string, i int) string {
	if i < len(r) {
		return r[i]
	}
	return "<missing>"
}
