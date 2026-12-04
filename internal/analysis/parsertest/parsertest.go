// Package parsertest holds helpers shared by parser tests.
package parsertest

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/testutil"
)

// Packet decodes an Ethernet frame into a parser context.
func Packet(t testing.TB, frame []byte) *analysis.Packet {
	t.Helper()
	gp := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	return analysis.NewPacket(gp, time.Unix(1_700_000_000, 0), 0, 0, false)
}

// Parse runs p on frame, failing the test on error or low confidence.
func Parse(t testing.TB, p analysis.Parser, frame []byte) *analysis.Result {
	t.Helper()
	pk := Packet(t, frame)
	if s := p.Sniff(pk); s < 50 {
		t.Errorf("%s: sniff score %d", p.Name(), s)
	}
	res, err := p.Parse(pk)
	if err != nil {
		t.Fatalf("%s: parse: %v", p.Name(), err)
	}
	if res.Confidence < 50 {
		t.Fatalf("%s: confidence %d", p.Name(), res.Confidence)
	}
	return res
}

// Hints renders hints as "field=value" for compact comparisons.
func Hints(res *analysis.Result) []string {
	var out []string
	for _, h := range res.Hints {
		out = append(out, h.Field+"="+h.Value)
	}
	return out
}

// WantHints fails unless every "field=value" in want is present (with the
// given subject MAC, if mac is non-empty).
func WantHints(t testing.TB, res *analysis.Result, mac string, want ...string) {
	t.Helper()
	have := map[string]bool{}
	for _, h := range res.Hints {
		if mac == "" || h.Subject.MAC == mac {
			have[h.Field+"="+h.Value] = true
		}
	}
	for _, w := range want {
		if !have[w] {
			t.Errorf("missing hint %q (subject %q); have %s", w, mac, strings.Join(Hints(res), "; "))
		}
	}
}

// NoHint fails if any hint has the given field.
func NoHint(t testing.TB, res *analysis.Result, field string) {
	t.Helper()
	for _, h := range res.Hints {
		if h.Field == field {
			t.Errorf("unexpected %s hint %q", field, h.Value)
		}
	}
}

// Tshark writes frames to a pcap and returns tshark's view of fields for the
// first packet, keyed by field name. Skips if tshark is missing.
func Tshark(t testing.TB, frame []byte, fields ...string) map[string]string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "p.pcap")
	testutil.WritePcap(t, path, frame)
	rows := testutil.Tshark(t, path, fields...)
	if len(rows) != 1 {
		t.Fatalf("tshark rows: %v", rows)
	}
	out := map[string]string{}
	for i, f := range fields {
		if i < len(rows[0]) {
			out[f] = rows[0][i]
		}
	}
	return out
}

// Equal fails with a labelled message if got != want.
func Equal(t testing.TB, what string, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: got %q, want %q", what, fmt.Sprint(got), fmt.Sprint(want))
	}
}

// DumpTshark logs tshark's verbose decode of frame (debugging aid).
func DumpTshark(t testing.TB, frame []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "p.pcap")
	testutil.WritePcap(t, path, frame)
	out, _ := exec.Command("tshark", "-n", "-V", "-r", path).CombinedOutput()
	t.Log(string(out))
}
