package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"erspan-generator/internal/config"
	"erspan-generator/internal/receiver"
)

const configWidth = 50

var (
	accent    = lipgloss.Color("#5FAFFF")
	dim       = lipgloss.NewStyle().Foreground(lipgloss.Color("#808080"))
	bold      = lipgloss.NewStyle().Bold(true)
	selected  = lipgloss.NewStyle().Reverse(true)
	errStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF5F5F"))
	okStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#5FD75F"))
	titleBar  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#000000")).Background(accent).Padding(0, 1)
	paneStyle = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#585858")).Padding(0, 1)
	focusPane = paneStyle.BorderForeground(accent)
)

func (m *Model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "erspan " + string(m.cfg.Mode)
	return v
}

func (m *Model) render() string {
	header, footer, bodyH := m.header(), m.footer(), m.bodyHeight()
	var body string
	switch m.overlay {
	case overlayIfaces:
		body = m.ifaceView(bodyH)
	case overlayColumns:
		body = m.columnView(bodyH)
	case overlayPrompt:
		body = m.promptView(bodyH)
	default:
		body = m.mainView(bodyH)
	}
	return lipgloss.JoinVertical(lipgloss.Left, header, body, footer)
}

func (m *Model) header() string {
	state := okStyle.Render("● running")
	if !m.running() {
		state = dim.Render("○ stopped")
	}
	if m.busy {
		state = dim.Render("… working")
	}
	up := ""
	if m.running() && !m.status.StartedAt.IsZero() {
		up = dim.Render("  up " + time.Since(m.status.StartedAt).Truncate(time.Second).String())
	}
	return clip(titleBar.Render("erspan")+" "+bold.Render(strings.ToUpper(string(m.cfg.Mode)))+"  "+state+up, m.width)
}

func (m *Model) footer() string {
	msg := strings.ReplaceAll(m.msg, "\n", "; ")
	if m.msgErr {
		msg = errStyle.Render(msg)
	}
	keys := "s start/stop · m mode · tab focus · enter edit · i iface · c columns · p pause · ^s save · ^o load · q quit"
	switch {
	case m.editing, m.overlay == overlayPrompt:
		keys = "enter accept · esc cancel"
	case m.overlay == overlayIfaces:
		keys = "↑/↓ select · enter choose · e type a name · esc cancel"
	case m.overlay == overlayColumns:
		keys = "↑/↓ select · space toggle · esc close"
	}
	return clip(msg, m.width) + "\n" + clip(dim.Render(keys), m.width)
}

// Layout: 1 header line, body, 2 footer lines. In recv mode the body is the
// config/stats panes (sized to content) above the packet log.
func (m *Model) bodyHeight() int { return max(3, m.height-3) }

func (m *Model) topHeight(cfgLines, statLines []string) int {
	h := m.bodyHeight()
	if m.cfg.Mode == config.ModeSend {
		return h
	}
	return min(h, max(len(cfgLines), len(statLines))+2)
}

func (m *Model) mainView(h int) string {
	cfgLines := m.configLines()
	statLines := m.statsLines()
	topH := m.topHeight(cfgLines, statLines)
	cw := min(configWidth, m.width/2)
	sw := m.width - cw

	cp := paneStyle
	if m.focus == focusConfig {
		cp = focusPane
	}
	top := lipgloss.JoinHorizontal(lipgloss.Top,
		box(cp, "Config", cfgLines, cw, topH),
		box(paneStyle, "Stats", statLines, sw, topH))
	if m.cfg.Mode == config.ModeSend || h-topH < 4 {
		return top
	}
	return lipgloss.JoinVertical(lipgloss.Left, top, m.logView(h-topH))
}

// box renders a bordered pane of exact outer size w×h with a title line.
func box(st lipgloss.Style, title string, lines []string, w, h int) string {
	inner := max(1, w-4) // border + padding
	rows := max(0, h-3)  // border + title
	out := []string{bold.Render(title)}
	for i := 0; i < rows && i < len(lines); i++ {
		out = append(out, clip(lines[i], inner))
	}
	return st.Width(w).Height(h).Render(strings.Join(out, "\n"))
}

func (m *Model) configLines() []string {
	var lines []string
	valW := configWidth - 4 - 14
	for i, f := range m.fields() {
		val := display(f, &m.cfg)
		if m.editing && i == m.cursor {
			m.input.SetWidth(valW)
			val = m.input.View()
		}
		line := fmt.Sprintf("%-13s %s", f.label, val)
		if i == m.cursor && m.focus == focusConfig && !m.editing {
			line = selected.Render(fmt.Sprintf("%-13s", f.label)) + " " + val
		}
		lines = append(lines, line)
	}
	if m.running() {
		lines = append(lines, "", dim.Render("stop (s) to edit"))
	}
	return lines
}

func (m *Model) statsLines() []string {
	st := m.status
	kv := func(k string, v any) string { return fmt.Sprintf("%-15s %v", k, v) }
	rate := fmt.Sprintf("%.0f pps  %s", m.pps, humanBits(m.bps))
	var l []string
	if st.Error != "" && !m.running() {
		l = append(l, errStyle.Render("error: "+st.Error), "")
	}
	switch {
	case st.Send != nil:
		i, s := st.SendInfo, st.Send
		l = append(l,
			kv("destination", i.Destination), kv("source", orDash(i.Source)),
			kv("egress", fmt.Sprintf("%s (mtu %d, max inner %d)", orDash(i.Egress), i.MTU, i.MaxInner)),
			kv("filter", i.Filter), "",
			kv("captured", s.Captured), kv("sent", s.Sent), kv("rate", rate),
			kv("truncated", s.Truncated), kv("send errors", s.SendErrors),
			kv("kernel drops", s.KernelDropped), kv("if drops", s.IfDropped))
		if s.LastError != "" {
			l = append(l, errStyle.Render("last error: "+s.LastError))
		}
	case st.Recv != nil:
		i, r := st.RecvInfo, st.Recv
		src := i.Interface
		if i.File != "" {
			src = i.File
		}
		l = append(l, kv("source", src))
		for _, w := range i.Warnings {
			l = append(l, errStyle.Render("warning: "+w))
		}
		l = append(l, "",
			kv("received", r.Received), kv("decoded", r.Decoded), kv("rate", rate),
			kv("filtered", r.Filtered), kv("non-erspan", r.NonERSPAN), kv("unsupported", r.Unsupported),
			kv("decode errors", r.DecodeErrors),
			kv("fragments", fmt.Sprintf("%d (reassembled %d, dropped %d)", r.Fragments, r.Reassembled, r.ReassemblyDropped)),
			kv("seq lost", r.SeqLost), kv("seq reordered", r.SeqReordered),
			kv("written", r.Written), kv("kernel drops", r.KernelDropped), kv("log dropped", st.EventsDropped))
	default:
		l = append(l, dim.Render("not started — press s"))
	}
	return l
}

func (m *Model) logRows() int {
	return max(1, m.bodyHeight()-m.topHeight(m.configLines(), m.statsLines())-4) // pane chrome: border, title, column header
}

func (m *Model) logView(h int) string {
	cols := m.cfg.UI.Columns
	rows := max(0, h-4) // border, title, column header
	top := m.logTop
	if m.follow {
		top = max(0, len(m.log)-rows)
	}
	mode := "following"
	if !m.follow {
		mode = "paused"
	}
	lines := []string{dim.Render(receiver.FormatRow(cols, receiver.Title))}
	for i := top; i < len(m.log) && i < top+rows; i++ {
		lines = append(lines, receiver.FormatRow(cols, m.log[i].Field))
	}
	st := paneStyle
	if m.focus == focusLog {
		st = focusPane
	}
	title := fmt.Sprintf("Packet log — %s — %d records", mode, len(m.log))
	return box(st, title, lines, m.width, h)
}

func (m *Model) ifaceView(h int) string {
	lines := []string{dim.Render(fmt.Sprintf("%-16s %6s  %s", "NAME", "MTU", "ADDRESSES"))}
	for i, ifc := range m.ifaces {
		state := ""
		if !ifc.Up {
			state = " (down)"
		}
		l := fmt.Sprintf("%-16s %6d  %s%s", ifc.Name, ifc.MTU, strings.Join(ifc.Addresses, " "), state)
		if i == m.ifaceCur {
			l = selected.Render(l)
		}
		lines = append(lines, l)
	}
	return box(focusPane, "Select capture interface", lines, m.width, h)
}

func (m *Model) columnView(h int) string {
	var lines []string
	for i, c := range config.AllColumns {
		mark := "[ ]"
		if slices.Contains(m.cfg.UI.Columns, c) {
			mark = "[x]"
		}
		l := fmt.Sprintf("%s %-12s %s", mark, c, dim.Render(receiver.Title(c)))
		if i == m.colCur {
			l = selected.Render(fmt.Sprintf("%s %-12s", mark, c)) + " " + dim.Render(receiver.Title(c))
		}
		lines = append(lines, l)
	}
	return box(focusPane, "Packet log columns", lines, min(m.width, 50), h)
}

func (m *Model) promptView(h int) string {
	verb := "Load config from"
	if m.promptSave {
		verb = "Save config to"
	}
	m.input.SetWidth(max(10, m.width-8))
	return box(focusPane, verb, []string{m.input.View()}, m.width, min(h, 5))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func humanBits(bps float64) string {
	for _, u := range []string{"b/s", "kb/s", "Mb/s", "Gb/s"} {
		if bps < 1000 {
			return fmt.Sprintf("%.1f %s", bps, u)
		}
		bps /= 1000
	}
	return fmt.Sprintf("%.1f Tb/s", bps)
}

// clip truncates a (possibly styled) line to w terminal cells.
func clip(s string, w int) string {
	if w <= 0 || lipgloss.Width(s) <= w {
		return s
	}
	return lipgloss.NewStyle().MaxWidth(w).Render(s)
}
