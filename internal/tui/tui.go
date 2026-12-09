// Package tui is the Bubble Tea front-end. It is a client of engine.Manager
// (via Controller) and holds no packet-processing logic.
package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsers/all"
	"erspan-generator/internal/assets"
	"erspan-generator/internal/capture"
	"erspan-generator/internal/config"
	"erspan-generator/internal/engine"
	"erspan-generator/internal/macfilter"
	"erspan-generator/internal/receiver"
)

// Controller is the subset of engine.Manager the TUI uses.
type Controller interface {
	SetConfig(config.Config) error
	Start() error
	Stop() error
	Status() engine.Status
	Subscribe(buf int) (<-chan engine.Event, func())
	Flows(limit int) []analysis.FlowRecord
	Assets() []assets.Asset
	MACExclusions() (*macfilter.File, error)
	UpdateMACExclusions(edit func(*macfilter.File) error) (*macfilter.File, []string, error)
}

const (
	maxLog       = 10000
	tickEvery    = 250 * time.Millisecond
	drainPerTick = 50000
	defaultPath  = "erspan.yaml"
	maxEnded     = 2000        // ended flows kept for the Flows tab
	maxFlowView  = 5000        // active flows fetched per poll
	pollEvery    = time.Second // Flows/Assets refresh (snapshots are not free)
)

// tab selects the recv-mode bottom pane.
type tab int

const (
	tabPackets tab = iota
	tabFlows
	tabAssets
)

var tabNames = []string{"Packets", "Flows", "Assets"}

type promptKind int

const (
	promptSave promptKind = iota
	promptLoad
	promptFilter
	promptExclAdd
	promptExclEdit
)

// listState is a cursor and viewport over a list.
type listState struct{ cur, top int }

type focus int

const (
	focusConfig focus = iota
	focusLog
)

type overlay int

const (
	overlayNone overlay = iota
	overlayIfaces
	overlayColumns
	overlayPrompt
	overlayAsset
	overlayExclude
)

type (
	tickMsg    struct{}
	startedMsg struct{ err error }
	stoppedMsg struct{}
)

type Model struct {
	ctl        Controller
	cfg        config.Config // authoritative while stopped; pushed to ctl on every change
	cfgPath    string
	listIfaces func() ([]capture.Interface, error)

	events <-chan engine.Event
	unsub  func()

	status   engine.Status
	prev     engine.Status
	pps, bps float64
	lastRate time.Time
	busy     bool // start/stop in flight

	width, height int
	focus         focus
	cursor        int
	editing       bool
	input         textinput.Model

	overlay  overlay
	ifaces   []capture.Interface
	ifaceCur int
	colCur   int
	prompt   promptKind

	log    []receiver.Record
	follow bool
	logTop int // first visible row when not following

	tab        tab
	filter     map[string]bool // protocol filter on all tabs; nil = everything
	filterText string
	active     []analysis.FlowRecord // last poll
	ended      []analysis.FlowRecord // from flow events, oldest first
	assetSnap  []assets.Asset        // last poll
	lastPoll   time.Time
	flowList   listState
	assetList  listState
	detail     *assets.Asset // asset detail overlay
	detailTop  int
	colSeen    map[string]int  // widest cell shown per table column this session (see fit)
	excl       *macfilter.File // MAC exclusion list, as last read
	exclWarns  []string
	exclList   listState
	promptBack overlay // where an exclusion prompt returns to

	msg    string
	msgErr bool
}

// New builds a TUI model around a controller and initial config.
func New(ctl Controller, cfg config.Config, cfgPath string) *Model {
	in := textinput.New()
	in.Prompt = ""
	ch, unsub := ctl.Subscribe(65536)
	m := &Model{
		ctl: ctl, cfg: cfg, cfgPath: cfgPath, listIfaces: capture.Interfaces,
		events: ch, unsub: unsub, input: in, follow: true, width: 100, height: 30,
	}
	_ = ctl.SetConfig(cfg)
	m.status = ctl.Status()
	return m
}

// Run starts the TUI and blocks until the user quits.
func Run(ctl Controller, cfg config.Config, cfgPath string) error {
	m := New(ctl, cfg, cfgPath)
	defer m.unsub()
	_, err := tea.NewProgram(m).Run()
	_ = ctl.Stop()
	return err
}

func tick() tea.Cmd { return tea.Tick(tickEvery, func(time.Time) tea.Msg { return tickMsg{} }) }

func (m *Model) Init() tea.Cmd { return tick() }

func (m *Model) running() bool { return m.status.State == engine.StateRunning }

func (m *Model) fields() []field {
	if m.cfg.Mode == config.ModeRecv {
		return recvFields
	}
	return sendFields
}

func (m *Model) info(s string)  { m.msg, m.msgErr = s, false }
func (m *Model) fail(err error) { m.msg, m.msgErr = err.Error(), true }

// push sends the local config to the controller (only possible when stopped).
func (m *Model) push() {
	if !m.running() {
		_ = m.ctl.SetConfig(m.cfg)
		m.status = m.ctl.Status()
	}
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tickMsg:
		m.refresh()
		return m, tick()
	case editorDoneMsg:
		m.editorDone(msg.err)
		return m, nil
	case startedMsg:
		m.busy = false
		m.status = m.ctl.Status()
		if msg.err != nil {
			m.fail(msg.err)
		} else {
			m.prev, m.lastRate, m.pps, m.bps = m.status, time.Now(), 0, 0
			m.info("started")
			if m.cfg.Mode == config.ModeRecv {
				m.log, m.active, m.ended, m.assetSnap, m.colSeen = m.log[:0], nil, nil, nil, nil
				m.flowList, m.assetList, m.lastPoll = listState{}, listState{}, time.Time{}
			}
		}
		return m, nil
	case stoppedMsg:
		m.busy = false
		m.refresh()
		return m, nil
	case tea.KeyPressMsg:
		return m.key(msg)
	}
	return m, nil
}

// refresh drains pending events into the log and polls status.
func (m *Model) refresh() {
drain:
	for range drainPerTick {
		select {
		case ev, ok := <-m.events:
			if !ok {
				break drain
			}
			switch {
			case ev.Kind == engine.EventRecord:
				m.log = append(m.log, *ev.Record)
			case ev.Kind == engine.EventFlow && ev.Flow.Event == "end":
				m.ended = append(m.ended, *ev.Flow)
			}
		default:
			break drain
		}
	}
	if n := len(m.log); n > maxLog {
		drop := n - maxLog + maxLog/10 // trim in chunks to amortise the copy
		m.log = slices.Delete(m.log, 0, drop)
		m.logTop = max(0, m.logTop-drop)
	}
	if n := len(m.ended); n > maxEnded {
		m.ended = slices.Delete(m.ended, 0, n-maxEnded+maxEnded/10)
	}
	if m.cfg.Mode == config.ModeRecv && m.tab != tabPackets && time.Since(m.lastPoll) >= pollEvery {
		m.poll()
	}

	wasRunning := m.running()
	m.status = m.ctl.Status()
	if now := time.Now(); now.Sub(m.lastRate) >= time.Second {
		m.pps, m.bps = engine.Rates(m.prev, m.status)
		m.prev, m.lastRate = m.status, now
	}
	if wasRunning && !m.running() {
		if m.status.Error != "" {
			m.msg, m.msgErr = "session ended: "+m.status.Error, true
		} else {
			m.info("stopped")
		}
	}
}

func (m *Model) key(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	if key == "ctrl+c" {
		_ = m.ctl.Stop()
		return m, tea.Quit
	}
	if m.editing {
		return m.editKey(k)
	}
	switch m.overlay {
	case overlayIfaces:
		return m.ifaceKey(key)
	case overlayColumns:
		return m.columnKey(key)
	case overlayPrompt:
		return m.promptKey(k)
	case overlayAsset:
		m.detailKey(key)
		return m, nil
	case overlayExclude:
		return m.exclKey(key)
	}

	switch key {
	case "q":
		_ = m.ctl.Stop()
		return m, tea.Quit
	case "s":
		return m, m.toggleRun()
	case "m":
		if m.running() {
			m.fail(engine.ErrRunning)
			return m, nil
		}
		if m.cfg.Mode == config.ModeSend {
			m.cfg.Mode = config.ModeRecv
		} else {
			m.cfg.Mode = config.ModeSend
		}
		m.cursor, m.focus = 0, focusConfig
		m.push()
		m.info("mode: " + string(m.cfg.Mode))
	case "tab":
		if m.cfg.Mode == config.ModeRecv && m.focus == focusConfig {
			m.focus = focusLog
		} else {
			m.focus = focusConfig
		}
	case "c":
		m.overlay, m.colCur = overlayColumns, 0
	case "p":
		m.follow = !m.follow
		if !m.follow {
			m.logTop = max(0, len(m.visiblePackets())-m.logRows())
		}
	case "1", "2", "3":
		if m.cfg.Mode == config.ModeRecv {
			m.tab, m.focus = tab(key[0]-'1'), focusLog
			m.poll()
		}
	case "/":
		if m.cfg.Mode == config.ModeRecv {
			m.overlay, m.prompt = overlayPrompt, promptFilter
			m.input.SetValue(m.filterText)
			m.input.CursorEnd()
			return m, m.input.Focus()
		}
	case "x":
		if m.cfg.Mode == config.ModeRecv && m.tab == tabAssets {
			return m, m.excludeSelected()
		}
	case "X":
		if m.cfg.Mode == config.ModeRecv {
			m.openExclusions()
		}
	case "i":
		return m.openIfaces()
	case "ctrl+s", "ctrl+o":
		if key == "ctrl+o" && m.running() {
			m.fail(engine.ErrRunning)
			return m, nil
		}
		m.overlay, m.prompt = overlayPrompt, promptLoad
		if key == "ctrl+s" {
			m.prompt = promptSave
		}
		path := m.cfgPath
		if path == "" {
			path = defaultPath
		}
		m.input.SetValue(path)
		m.input.CursorEnd()
		return m, m.input.Focus()
	default:
		if m.focus == focusLog {
			m.paneKey(key)
		} else {
			return m.configKey(key)
		}
	}
	return m, nil
}

func (m *Model) toggleRun() tea.Cmd {
	if m.busy {
		return nil
	}
	m.busy = true
	ctl := m.ctl
	if m.running() {
		m.info("stopping…")
		return func() tea.Msg { _ = ctl.Stop(); return stoppedMsg{} }
	}
	if err := ctl.SetConfig(m.cfg); err != nil {
		m.busy = false
		m.fail(err)
		return nil
	}
	m.info("starting…")
	return func() tea.Msg { return startedMsg{ctl.Start()} }
}

func (m *Model) configKey(key string) (tea.Model, tea.Cmd) {
	fs := m.fields()
	switch key {
	case "up", "k":
		m.cursor = (m.cursor + len(fs) - 1) % len(fs)
	case "down", "j":
		m.cursor = (m.cursor + 1) % len(fs)
	case "enter", "space", "backspace", "delete":
		if m.running() {
			m.fail(engine.ErrRunning)
			return m, nil
		}
		f := fs[m.cursor]
		if key == "backspace" || key == "delete" {
			if f.kind == kindText || f.kind == kindIface {
				_ = f.set(&m.cfg, "")
				m.push()
			}
			return m, nil
		}
		switch f.kind {
		case kindBool:
			_ = f.set(&m.cfg, map[bool]string{true: "false", false: "true"}[f.get(&m.cfg) == "true"])
			m.push()
		case kindEnum:
			_ = f.set(&m.cfg, next(f.options, f.get(&m.cfg)))
			m.push()
		case kindIface:
			if key == "enter" {
				return m.openIfaces()
			}
		default:
			if key == "enter" {
				return m, m.startEdit(f)
			}
		}
	}
	return m, nil
}

func (m *Model) startEdit(f field) tea.Cmd {
	m.editing = true
	m.input.SetValue(f.get(&m.cfg))
	m.input.CursorEnd()
	return m.input.Focus()
}

func (m *Model) editKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "esc":
		m.editing = false
		m.input.Blur()
		return m, nil
	case "enter":
		f := m.fields()[m.cursor]
		if err := f.set(&m.cfg, m.input.Value()); err != nil {
			m.fail(err)
			return m, nil
		}
		m.editing = false
		m.input.Blur()
		m.push()
		m.info(f.label + " updated")
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(k)
	return m, cmd
}

func (m *Model) openIfaces() (tea.Model, tea.Cmd) {
	if m.running() {
		m.fail(engine.ErrRunning)
		return m, nil
	}
	ifs, err := m.listIfaces()
	if err != nil {
		m.fail(err)
		return m, nil
	}
	m.ifaces, m.ifaceCur, m.overlay = ifs, 0, overlayIfaces
	m.cursor = 0 // the Interface field is first in both modes
	return m, nil
}

func (m *Model) ifaceKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc", "q":
		m.overlay = overlayNone
	case "up", "k":
		m.ifaceCur = max(0, m.ifaceCur-1)
	case "down", "j":
		m.ifaceCur = min(len(m.ifaces)-1, m.ifaceCur+1)
	case "e":
		m.overlay = overlayNone
		return m, m.startEdit(m.fields()[0])
	case "enter":
		if len(m.ifaces) > 0 {
			_ = m.fields()[0].set(&m.cfg, m.ifaces[m.ifaceCur].Name)
			m.push()
			m.info("interface: " + m.ifaces[m.ifaceCur].Name)
		}
		m.overlay = overlayNone
	}
	return m, nil
}

func (m *Model) columnKey(key string) (tea.Model, tea.Cmd) {
	all := config.AllColumns
	switch key {
	case "esc", "c", "q", "enter":
		m.overlay = overlayNone
	case "up", "k":
		m.colCur = max(0, m.colCur-1)
	case "down", "j":
		m.colCur = min(len(all)-1, m.colCur+1)
	case "space", "x":
		name := all[m.colCur]
		var cols []string
		for _, c := range all { // keep canonical order
			on := slices.Contains(m.cfg.UI.Columns, c)
			if c == name {
				on = !on
			}
			if on {
				cols = append(cols, c)
			}
		}
		if len(cols) > 0 {
			m.cfg.UI.Columns = cols
			m.push()
		}
	}
	return m, nil
}

func (m *Model) promptKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "esc":
		m.overlay = overlayNone
		if m.prompt == promptExclAdd || m.prompt == promptExclEdit {
			m.overlay = m.promptBack
		}
		m.input.Blur()
		return m, nil
	case "enter":
		path := m.input.Value()
		m.overlay = overlayNone
		m.input.Blur()
		if m.prompt == promptExclAdd || m.prompt == promptExclEdit {
			m.overlay = m.promptBack
			m.exclPromptDone(path)
			return m, nil
		}
		if m.prompt == promptFilter {
			if err := m.setFilter(path); err != nil {
				m.fail(err)
			}
			return m, nil
		}
		if m.prompt == promptSave {
			if err := config.Save(path, m.cfg); err != nil {
				m.fail(err)
				return m, nil
			}
			m.info("saved " + path)
		} else {
			c, err := config.Load(path)
			if err != nil {
				m.fail(err)
				return m, nil
			}
			m.cfg, m.cursor = c, 0
			m.push()
			m.info("loaded " + path)
		}
		m.cfgPath = path
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(k)
	return m, cmd
}

// logKey scrolls the packet log. Scrolling pauses follow mode; end/G resumes it.
func (m *Model) logKey(key string) {
	rows := m.logRows()
	maxTop := max(0, len(m.visiblePackets())-rows)
	if m.follow {
		m.logTop = maxTop
	}
	switch key {
	case "up", "k":
		m.logTop--
	case "down", "j":
		m.logTop++
	case "pgup":
		m.logTop -= rows
	case "pgdown":
		m.logTop += rows
	case "home", "g":
		m.logTop = 0
	case "end", "G":
		m.follow = true
		return
	default:
		return
	}
	m.follow = false
	m.logTop = max(0, min(m.logTop, maxTop))
}

// poll refreshes the data behind the visible Flows/Assets tab.
func (m *Model) poll() {
	switch m.tab {
	case tabFlows:
		m.active = m.ctl.Flows(maxFlowView)
	case tabAssets:
		m.assetSnap = m.ctl.Assets()
	}
	m.lastPoll = time.Now()
}

// setFilter parses a comma-separated protocol list ("" clears it).
func (m *Model) setFilter(s string) error {
	f := map[string]bool{}
	var names []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if !slices.Contains(all.Names(), p) {
			return fmt.Errorf("unknown protocol %q (known: %s)", p, strings.Join(all.Names(), ","))
		}
		f[p] = true
		names = append(names, p)
	}
	m.filter, m.filterText = nil, ""
	if len(f) > 0 {
		m.filter, m.filterText = f, strings.Join(names, ",")
		m.info("filter: " + m.filterText)
	} else {
		m.info("filter cleared")
	}
	m.flowList, m.assetList, m.logTop = listState{}, listState{}, 0
	return nil
}

func (m *Model) visiblePackets() []receiver.Record {
	if m.filter == nil {
		return m.log
	}
	var out []receiver.Record
	for _, r := range m.log {
		if r.App != nil && m.filter[r.App.Protocol] {
			out = append(out, r)
		}
	}
	return out
}

// visibleFlows lists active flows (most recent first), then ended ones
// (most recently ended first).
func (m *Model) visibleFlows() []analysis.FlowRecord {
	out := make([]analysis.FlowRecord, 0, len(m.active)+len(m.ended))
	for _, f := range m.active {
		if m.filter == nil || m.filter[f.App] {
			out = append(out, f)
		}
	}
	for i := len(m.ended) - 1; i >= 0; i-- {
		if f := m.ended[i]; m.filter == nil || m.filter[f.App] {
			out = append(out, f)
		}
	}
	return out
}

func (m *Model) visibleAssets() []assets.Asset {
	if m.filter == nil {
		return m.assetSnap
	}
	var out []assets.Asset
	for _, a := range m.assetSnap {
		if slices.ContainsFunc(a.Protocols, func(p string) bool { return m.filter[p] }) {
			out = append(out, a)
		}
	}
	return out
}

// paneKey handles keys for the focused recv bottom pane.
func (m *Model) paneKey(key string) {
	switch m.tab {
	case tabPackets:
		m.logKey(key)
	case tabFlows:
		m.flowList.move(key, len(m.visibleFlows()), m.logRows())
	case tabAssets:
		as := m.visibleAssets()
		if key == "enter" && m.assetList.cur < len(as) {
			a := as[m.assetList.cur]
			m.detail, m.detailTop, m.overlay = &a, 0, overlayAsset
			return
		}
		m.assetList.move(key, len(as), m.logRows())
	}
}

// move applies a navigation key and keeps the cursor in view.
func (l *listState) move(key string, n, rows int) {
	switch key {
	case "up", "k":
		l.cur--
	case "down", "j":
		l.cur++
	case "pgup":
		l.cur -= rows
	case "pgdown":
		l.cur += rows
	case "home", "g":
		l.cur = 0
	case "end", "G":
		l.cur = n - 1
	}
	l.clamp(n, rows)
}

func (l *listState) clamp(n, rows int) {
	l.cur = max(0, min(l.cur, n-1))
	if l.cur < l.top {
		l.top = l.cur
	}
	if l.cur >= l.top+rows {
		l.top = l.cur - rows + 1
	}
	l.top = max(0, min(l.top, n-rows))
}

func (m *Model) detailKey(key string) {
	switch key {
	case "esc", "q", "enter":
		m.overlay, m.detail = overlayNone, nil
	case "up", "k":
		m.detailTop = max(0, m.detailTop-1)
	case "down", "j":
		m.detailTop++
	case "pgup":
		m.detailTop = max(0, m.detailTop-m.bodyHeight()+3)
	case "pgdown":
		m.detailTop += m.bodyHeight() - 3
	case "home", "g":
		m.detailTop = 0
	}
}
