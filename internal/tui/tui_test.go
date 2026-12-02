package tui

import (
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"erspan-generator/internal/capture"
	"erspan-generator/internal/config"
	"erspan-generator/internal/engine"
	"erspan-generator/internal/erspan"
	"erspan-generator/internal/testutil"
)

func press(t *testing.T, m *Model, keys ...string) {
	t.Helper()
	for _, k := range keys {
		var msg tea.KeyPressMsg
		switch k {
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "tab":
			msg = tea.KeyPressMsg{Code: tea.KeyTab}
		case "up":
			msg = tea.KeyPressMsg{Code: tea.KeyUp}
		case "down":
			msg = tea.KeyPressMsg{Code: tea.KeyDown}
		case "backspace":
			msg = tea.KeyPressMsg{Code: tea.KeyBackspace}
		case "space":
			msg = tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		case "ctrl+s":
			msg = tea.KeyPressMsg{Code: 's', Mod: tea.ModCtrl}
		case "ctrl+o":
			msg = tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl}
		default:
			msg = tea.KeyPressMsg{Code: []rune(k)[0], Text: k}
		}
		if got := msg.String(); got != k {
			t.Fatalf("key helper: %q renders as %q", k, got)
		}
		_, cmd := m.Update(msg)
		runCmd(m, cmd)
	}
}

func typeText(t *testing.T, m *Model, s string) {
	for _, r := range s {
		_, cmd := m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		runCmd(m, cmd)
	}
}

// runCmd executes start/stop commands synchronously (others, like cursor
// blink, are ignored).
func runCmd(m *Model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	select {
	case msg := <-done:
		switch msg.(type) {
		case startedMsg, stoppedMsg:
			m.Update(msg)
		}
	case <-time.After(50 * time.Millisecond):
	}
}

func newModel(t *testing.T, cfg config.Config) *Model {
	m := New(engine.NewManager(cfg), cfg, "")
	m.listIfaces = func() ([]capture.Interface, error) {
		return []capture.Interface{{Name: "eth0", MTU: 1500, Up: true}, {Name: "eth1", MTU: 9000, Up: true}}, nil
	}
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	t.Cleanup(m.unsub)
	return m
}

func fieldIndex(t *testing.T, m *Model, label string) int {
	i := slices.IndexFunc(m.fields(), func(f field) bool { return f.label == label })
	if i < 0 {
		t.Fatalf("no field %q", label)
	}
	return i
}

func moveTo(t *testing.T, m *Model, label string) {
	for m.cursor != fieldIndex(t, m, label) {
		press(t, m, "down")
	}
}

func TestModeToggleAndEditing(t *testing.T) {
	m := newModel(t, config.Default())
	press(t, m, "m")
	if m.cfg.Mode != config.ModeRecv {
		t.Fatal("want recv")
	}
	press(t, m, "m")

	moveTo(t, m, "Destination")
	press(t, m, "enter")
	typeText(t, m, "192.0.2.9")
	press(t, m, "enter")
	if m.cfg.Send.Destination != "192.0.2.9" || m.editing {
		t.Fatalf("destination %q editing=%v", m.cfg.Send.Destination, m.editing)
	}

	moveTo(t, m, "Session ID")
	press(t, m, "enter", "backspace")
	typeText(t, m, "x")
	press(t, m, "enter")
	if !m.editing || !m.msgErr || m.cfg.Send.SessionID != 1 {
		t.Fatalf("bad int should keep editing with error: editing=%v msg=%q", m.editing, m.msg)
	}
	press(t, m, "esc")

	moveTo(t, m, "Oversize")
	press(t, m, "enter")
	if m.cfg.Send.Oversize != config.OversizeFragment {
		t.Fatalf("oversize %q", m.cfg.Send.Oversize)
	}
	moveTo(t, m, "Promiscuous")
	press(t, m, "space")
	if m.cfg.Send.Promiscuous {
		t.Fatal("promiscuous should toggle off")
	}
}

func TestInterfacePickerClearsReadFile(t *testing.T) {
	cfg := config.Default()
	cfg.Send.ReadFile = "x.pcap"
	m := newModel(t, cfg)
	press(t, m, "i", "down", "enter")
	if m.cfg.Send.Interface != "eth1" || m.cfg.Send.ReadFile != "" || m.overlay != overlayNone {
		t.Fatalf("send: %+v overlay=%v", m.cfg.Send, m.overlay)
	}
	// Manual entry from the picker.
	press(t, m, "i", "e", "backspace", "backspace", "backspace", "backspace")
	typeText(t, m, "veth0")
	press(t, m, "enter")
	if m.cfg.Send.Interface != "veth0" {
		t.Fatalf("manual iface %q", m.cfg.Send.Interface)
	}
}

func TestColumnsToggle(t *testing.T) {
	m := newModel(t, config.Default())
	press(t, m, "c", "space") // first column is "time", on by default
	if slices.Contains(m.cfg.UI.Columns, "time") {
		t.Fatal("time should be off")
	}
	press(t, m, "down", "space") // outer_src on
	press(t, m, "esc")
	if !slices.Contains(m.cfg.UI.Columns, "outer_src") || m.overlay != overlayNone {
		t.Fatalf("columns %v", m.cfg.UI.Columns)
	}
	if m.cfg.UI.Columns[0] != "outer_src" {
		t.Fatalf("columns should keep canonical order: %v", m.cfg.UI.Columns)
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "saved.yaml")
	cfg := config.Default()
	cfg.Send.Destination = "2001:db8::5"
	m := newModel(t, cfg)
	press(t, m, "ctrl+s")
	m.input.SetValue(path)
	press(t, m, "enter")
	if m.msgErr {
		t.Fatal(m.msg)
	}
	got, err := config.Load(path)
	if err != nil || got.Send.Destination != "2001:db8::5" {
		t.Fatalf("saved: %+v %v", got.Send, err)
	}

	m2 := newModel(t, config.Default())
	press(t, m2, "ctrl+o")
	m2.input.SetValue(path)
	press(t, m2, "enter")
	if m2.cfg.Send.Destination != "2001:db8::5" || m2.cfgPath != path {
		t.Fatalf("loaded: %+v", m2.cfg.Send)
	}
}

func TestRecvRunPopulatesLog(t *testing.T) {
	in := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1, DstPort: 4789}.Build(t)
	var frames [][]byte
	for i := range 5 {
		b := make([]byte, erspan.Overhead+len(in))
		erspan.Header{Seq: uint32(i), SessionID: 2}.Put(b)
		copy(b[erspan.Overhead:], in)
		frames = append(frames, testutil.WrapOuter(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), b))
	}
	path := filepath.Join(t.TempDir(), "e.pcap")
	testutil.WritePcap(t, path, frames...)

	cfg := config.Default()
	cfg.Mode = config.ModeRecv
	cfg.Recv.ReadFile = path
	m := newModel(t, cfg)
	press(t, m, "s")
	if m.msgErr {
		t.Fatal(m.msg)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(m.log) < 5 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		m.Update(tickMsg{})
	}
	if len(m.log) != 5 {
		t.Fatalf("log has %d records", len(m.log))
	}
	for m.running() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		m.Update(tickMsg{})
	}
	view := m.render()
	if !strings.Contains(view, "4789") || !strings.Contains(view, "5 records") {
		t.Fatalf("view missing log content:\n%s", view)
	}
	if !strings.Contains(view, "decoded") {
		t.Fatalf("view missing stats:\n%s", view)
	}
}

func TestEditBlockedWhileRunningMessage(t *testing.T) {
	m := newModel(t, config.Default())
	m.status.State = engine.StateRunning // simulate
	press(t, m, "m")
	if !m.msgErr || m.cfg.Mode != config.ModeSend {
		t.Fatal("mode change should be refused while running")
	}
}

func TestRenderFitsTerminal(t *testing.T) {
	for _, mode := range []config.Mode{config.ModeSend, config.ModeRecv} {
		for _, sz := range [][2]int{{120, 40}, {80, 24}, {60, 20}} {
			cfg := config.Default()
			cfg.Mode = mode
			m := newModel(t, cfg)
			m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
			m.fail(errorsJoin("first line", "second line"))
			for _, ov := range []overlay{overlayNone, overlayColumns, overlayIfaces, overlayPrompt} {
				m.overlay = ov
				out := m.render()
				lines := strings.Split(out, "\n")
				if len(lines) > sz[1] {
					t.Errorf("%s %v overlay %d: %d lines > height %d", mode, sz, ov, len(lines), sz[1])
				}
				for i, l := range lines {
					if w := lipgloss.Width(l); w > sz[0] {
						t.Errorf("%s %v overlay %d line %d: width %d > %d", mode, sz, ov, i, w, sz[0])
					}
				}
			}
		}
	}
}

type joinErr string

func (e joinErr) Error() string { return string(e) }

func errorsJoin(a, b string) error { return joinErr(a + "\n" + b) }
