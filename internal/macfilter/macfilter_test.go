package macfilter

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseEntry(t *testing.T) {
	for in, want := range map[string]string{
		"ba:be:*":             "ba:be:*",
		" BA-BE-* ":           "ba:be:*",
		"00:80:F4:00:00:02":   "00:80:f4:00:00:02",
		"00:80:f4:*":          "00:80:f4:*",
		"00:80:f4:00:00:*":    "00:80:f4:00:00:*",
		"00:80:f4:00:00:02:*": "00:80:f4:00:00:02",
	} {
		if got, err := ParseEntry(in); err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "*", ":*", "ba:be", "ba:be:", "b:be:*", "zz:*", "ba:be:00:00:00:01:02", "ba:be:00:00:00:01:02:*", "babe:*"} {
		if got, err := ParseEntry(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestMatch(t *testing.T) {
	f := &File{lines: []string{"ba:be:*", "00:80:f4:00:00:02", "# 00:00:0c:*"}}
	l, warns := f.List()
	if len(warns) != 0 || l.Len() != 2 {
		t.Fatalf("%v %d", warns, l.Len())
	}
	for mac, want := range map[string]bool{
		"ba:be:00:00:00:01": true, "ba:bf:00:00:00:01": false, "00:ba:be:00:00:01": false,
		"00:80:f4:00:00:02": true, "00:80:f4:00:00:03": false, "00:00:0c:00:00:01": false, "": false,
	} {
		if l.Match(mac) != want {
			t.Errorf("%s: %v", mac, !want)
		}
	}
	if (*List)(nil).Match("ba:be:00:00:00:01") {
		t.Error("nil list matched")
	}
}

func TestSeedAndRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a", "b", "mac-exclude.txt")
	f, err := Open(path)
	if err != nil || f.Exists || !slices.Equal(f.Entries(), []string{"ba:be:*"}) {
		t.Fatalf("seed: %v %v %v", err, f.Exists, f.Entries())
	}
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != Seed {
		t.Fatalf("saved seed:\n%s", b)
	}
	g, err := Open(path)
	if err != nil || !g.Exists || !slices.Equal(g.Entries(), f.Entries()) {
		t.Fatalf("reopen: %v %v %v", err, g.Exists, g.Entries())
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 1 {
		t.Errorf("temp file left behind: %v", ents)
	}
}

func TestEditsPreserveComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(path, []byte("# header\nba:be:*  # lab VMs\n\n00:80:f4:00:00:02\nnot-a-mac\n"), 0o644)
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, warns := f.List(); len(warns) != 1 || !strings.HasPrefix(warns[0], "line 5: ") {
		t.Fatalf("warnings %v", warns)
	}
	if err := f.Add("BA-BE-*"); err == nil {
		t.Error("duplicate (other spelling) accepted")
	}
	if err := f.Replace(1, "ba:be:*"); err == nil {
		t.Error("replace into a duplicate accepted")
	}
	if err := f.Add("x"); err == nil {
		t.Error("invalid entry accepted")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(f.Replace(0, "BA:BE:00:*"))
	must(f.Delete(2)) // not-a-mac
	must(f.Add("00:00:0c:*"))
	must(f.Replace(1, "00:80:f4:*"))
	must(f.Save())
	b, _ := os.ReadFile(path)
	want := "# header\nba:be:00:* # lab VMs\n\n00:80:f4:*\n00:00:0c:*\n"
	if string(b) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b, want)
	}
	if f.Replace(3, "aa:*") == nil || f.Delete(-1) == nil {
		t.Error("out-of-range index accepted")
	}
}
