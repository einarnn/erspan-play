package tui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"erspan-generator/internal/assets"
	"erspan-generator/internal/config"
)

func exclModel(t *testing.T) (*Model, string) {
	path := filepath.Join(t.TempDir(), "erspan", "mac-exclude.txt")
	cfg := config.Default()
	cfg.Mode, cfg.Recv.ReadFile, cfg.Analysis.MACExcludeFile = config.ModeRecv, plantPcap(t), path
	m := newModel(t, cfg)
	runToEnd(t, m)
	return m, path
}

func entries(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var es []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			es = append(es, l)
		}
	}
	return es
}

func TestExcludeSelectedAsset(t *testing.T) {
	m, path := exclModel(t)
	press(t, m, "3")
	i := slices.IndexFunc(m.visibleAssets(), func(a assets.Asset) bool { return a.MAC == plcMAC.String() })
	for range i {
		press(t, m, "down")
	}
	press(t, m, "x")
	if m.overlay != overlayPrompt || m.prompt != promptExclAdd || m.input.Value() != plcMAC.String() {
		t.Fatalf("prompt: overlay=%d prompt=%d value=%q", m.overlay, m.prompt, m.input.Value())
	}
	m.input.SetValue("00:80:F4:*") // trimmed to the vendor prefix
	press(t, m, "enter")
	if m.overlay != overlayNone || m.msgErr || !strings.Contains(m.msg, "excluded 00:80:f4:*") {
		t.Fatalf("after enter: overlay=%d msg=%q", m.overlay, m.msg)
	}
	parsertest(t, entries(t, path), []string{"ba:be:*", "00:80:f4:*"})
	if slices.ContainsFunc(m.visibleAssets(), func(a assets.Asset) bool { return a.MAC == plcMAC.String() }) || len(m.visibleAssets()) != 2 {
		t.Fatalf("PLC still in the inventory: %d assets", len(m.visibleAssets()))
	}
	if v := m.render(); strings.Contains(v, "BMX P34 2020") {
		t.Fatalf("view:\n%s", v)
	}

	press(t, m, "x", "esc") // esc cancels without saving
	if m.overlay != overlayNone || len(entries(t, path)) != 2 {
		t.Fatal("esc saved")
	}
	m.assetSnap = []assets.Asset{{Key: "ip:192.0.2.10", IP: "192.0.2.10", Behind: "00:00:0c:00:00:fe"}}
	m.assetList = listState{}
	press(t, m, "x")
	if m.overlay != overlayNone || !m.msgErr || !strings.Contains(m.msg, "no MAC") {
		t.Fatalf("IP-keyed asset: overlay=%d msg=%q", m.overlay, m.msg)
	}
}

func TestExclusionEditor(t *testing.T) {
	m, path := exclModel(t)
	press(t, m, "X")
	if m.overlay != overlayExclude || m.excl.Exists != true { // created at session start
		t.Fatalf("overlay=%d exists=%v", m.overlay, m.excl != nil && m.excl.Exists)
	}
	if v := m.render(); !strings.Contains(v, "ba:be:*") || !strings.Contains(v, "mac-exclude.txt") {
		t.Fatalf("view:\n%s", v)
	}

	press(t, m, "a")
	m.input.SetValue("00:80:f4:00:00:02")
	press(t, m, "enter")
	press(t, m, "a")
	m.input.SetValue("zz")
	press(t, m, "enter")
	if m.overlay != overlayExclude || !m.msgErr {
		t.Fatalf("invalid entry: overlay=%d msg=%q", m.overlay, m.msg)
	}
	parsertest(t, entries(t, path), []string{"ba:be:*", "00:80:f4:00:00:02"})

	press(t, m, "down", "enter") // edit the second entry
	if m.prompt != promptExclEdit || m.input.Value() != "00:80:f4:00:00:02" {
		t.Fatalf("edit prompt %d %q", m.prompt, m.input.Value())
	}
	m.input.SetValue("00:80:f4:*")
	press(t, m, "enter")
	parsertest(t, entries(t, path), []string{"ba:be:*", "00:80:f4:*"})
	press(t, m, "esc", "3")
	if len(m.visibleAssets()) != 2 {
		t.Fatalf("edit not applied to the inventory: %d assets", len(m.visibleAssets()))
	}

	press(t, m, "X", "up", "d") // delete ba:be:*
	parsertest(t, entries(t, path), []string{"00:80:f4:*"})

	// An external edit (as by $EDITOR) is picked up when the editor exits;
	// invalid lines are shown, not fatal.
	os.WriteFile(path, []byte("00:80:f4:*\n00:00:0c:*\nnope\n"), 0o644)
	m.editorDone(nil)
	if !slices.Equal(m.excl.Entries(), []string{"00:80:f4:*", "00:00:0c:*", "nope"}) || len(m.exclWarns) != 1 {
		t.Fatalf("reload: %v %v", m.excl.Entries(), m.exclWarns)
	}
	if v := m.render(); !strings.Contains(v, "invalid, ignored: line 3") {
		t.Fatalf("view:\n%s", v)
	}
	press(t, m, "esc")
	if m.overlay != overlayNone || len(m.ctl.Assets()) != 1 { // the SCADA host's Cisco OUI is excluded too
		t.Fatalf("overlay=%d assets=%d", m.overlay, len(m.ctl.Assets()))
	}

	// A deleted entry the user still sees is not deleted by position.
	press(t, m, "X")
	os.WriteFile(path, []byte("00:00:0c:*\n"), 0o644)
	press(t, m, "d") // cursor on 00:80:f4:*, gone from the file
	if !m.msgErr || !strings.Contains(m.msg, "no longer in") {
		t.Fatalf("stale delete: %q", m.msg)
	}
	parsertest(t, entries(t, path), []string{"00:00:0c:*"})
}

func TestExclusionEditorWritesSeedBeforeEditor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x", "mac-exclude.txt")
	cfg := config.Default()
	cfg.Mode, cfg.Analysis.MACExcludeFile = config.ModeRecv, path
	m := newModel(t, cfg)
	press(t, m, "X")
	if m.overlay != overlayExclude || m.excl.Exists {
		t.Fatalf("overlay=%d exists=%v", m.overlay, m.excl.Exists)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "true")
	press(t, m, "E")
	if es := entries(t, path); !slices.Equal(es, []string{"ba:be:*"}) || !m.excl.Exists {
		t.Fatalf("seed not written before the editor: %v", es)
	}

	send := newModel(t, config.Default())
	press(t, send, "X")
	if send.overlay != overlayNone {
		t.Fatal("exclusions opened in send mode")
	}
}

func parsertest(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("entries %v, want %v", got, want)
	}
}
