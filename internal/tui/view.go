package tui

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"erspan-generator/internal/analysis"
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
	case overlayAsset:
		body = m.detailView(bodyH)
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
	if m.cfg.Mode == config.ModeRecv {
		keys = "s start/stop · m mode · tab focus · 1/2/3 tabs · / filter · enter edit · i iface · c cols · p pause · ^s/^o save/load · q quit"
	}
	switch {
	case m.editing, m.overlay == overlayPrompt:
		keys = "enter accept · esc cancel"
	case m.overlay == overlayIfaces:
		keys = "↑/↓ select · enter choose · e type a name · esc cancel"
	case m.overlay == overlayColumns:
		keys = "↑/↓ select · space toggle · esc close"
	case m.overlay == overlayAsset:
		keys = "↑/↓ pgup/pgdn scroll · esc close"
	case m.focus == focusLog && m.tab == tabAssets:
		keys = "↑/↓ select · enter details · 1/2/3 tabs · / filter · tab focus · s start/stop · q quit"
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
	return lipgloss.JoinVertical(lipgloss.Left, top, m.paneView(h-topH))
}

// box renders a bordered pane of exact outer size w×h with a title line.
func box(st lipgloss.Style, title string, lines []string, w, h int) string {
	inner := max(1, w-4) // border + padding
	rows := max(0, h-3)  // border + title
	out := []string{clip(bold.Render(title), inner)}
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

// paneView renders the recv bottom pane: a tab strip and the selected tab.
func (m *Model) paneView(h int) string {
	rows := max(0, h-4) // border, title, column header
	var head, status string
	var lines []string
	switch m.tab {
	case tabPackets:
		head, lines, status = m.packetLines(rows)
	case tabFlows:
		head, lines, status = m.flowLines(rows)
	case tabAssets:
		head, lines, status = m.assetLines(rows)
	}
	if m.filterText != "" {
		status += " — filter: " + m.filterText
	}
	st := paneStyle
	if m.focus == focusLog {
		st = focusPane
	}
	return box(st, m.tabStrip()+"  "+dim.Render(status), append([]string{dim.Render(head)}, lines...), m.width, h)
}

func (m *Model) tabStrip() string {
	var parts []string
	for i, n := range tabNames {
		label := fmt.Sprintf("%d %s", i+1, n)
		if tab(i) == m.tab {
			label = selected.Render(label)
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, " ")
}

func (m *Model) packetLines(rows int) (string, []string, string) {
	cols := m.cfg.UI.Columns
	recs := m.visiblePackets()
	top := m.logTop
	if m.follow {
		top = max(0, len(recs)-rows)
	}
	mode := "following"
	if !m.follow {
		mode = "paused"
	}
	var lines []string
	for i := top; i < len(recs) && i < top+rows; i++ {
		lines = append(lines, receiver.FormatRow(cols, recs[i].Field))
	}
	return receiver.FormatRow(cols, receiver.Title), lines, fmt.Sprintf("%s — %d records", mode, len(recs))
}

// listLines renders rows of a cursor list, highlighting the cursor when
// the pane has focus.
func (m *Model) listLines(l *listState, n, rows int, row func(int) string) []string {
	l.clamp(n, rows)
	var lines []string
	for i := l.top; i < n && i < l.top+rows; i++ {
		r := row(i)
		if i == l.cur && m.focus == focusLog {
			r = selected.Render(r)
		}
		lines = append(lines, r)
	}
	return lines
}

const flowHead = "CLIENT                 SERVER                 L4   APP          PKTS    BYTES      DUR STATE         TXN m/u/o RTT"

func (m *Model) flowLines(rows int) (string, []string, string) {
	fs := m.visibleFlows()
	lines := m.listLines(&m.flowList, len(fs), rows, func(i int) string { return flowRow(fs[i]) })
	n := 0
	for _, f := range fs {
		if f.Event != "end" {
			n++
		}
	}
	return flowHead, lines, fmt.Sprintf("%d active, %d ended", n, len(fs)-n)
}

func flowRow(f analysis.FlowRecord) string {
	state := "active"
	if f.Event == "end" {
		state = "end:" + f.Reason
	}
	txn := ""
	if f.Matched+f.Unanswered+f.Orphans > 0 {
		txn = fmt.Sprintf("%d/%d/%d %s", f.Matched, f.Unanswered, f.Orphans, f.RTTAvg.Round(time.Microsecond))
	}
	return fmt.Sprintf("%-22s %-22s %-4s %-7s %9s %8s %8s %-13s %s", trunc(f.Client, 22), trunc(f.Server, 22), f.Transport,
		trunc(orDash(f.App), 7), fmt.Sprintf("%d/%d", f.ClientPkts, f.ServerPkts), humanBytes(f.ClientBytes+f.ServerBytes),
		f.Last.Sub(f.First).Round(time.Millisecond), trunc(state, 13), txn)
}

const assetHead = "ASSET               VENDOR             MODEL            NAME               IPS             PROTOCOLS    ROLES"

func (m *Model) assetLines(rows int) (string, []string, string) {
	as := m.visibleAssets()
	lines := m.listLines(&m.assetList, len(as), rows, func(i int) string {
		a := as[i]
		key := a.Key
		if a.Router {
			key += " (router)"
		}
		name := a.Best("hostname")
		if name == "" {
			name = a.Best("device_name")
		}
		ips := strings.Join(a.IPs[:min(2, len(a.IPs))], ",")
		if len(a.IPs) > 2 {
			ips += fmt.Sprintf(",+%d", len(a.IPs)-2)
		}
		return fmt.Sprintf("%-19s %-18s %-16s %-18s %-15s %-12s %s", trunc(key, 19), trunc(orDash(a.Best("vendor")), 18),
			trunc(orDash(a.Best("model")), 16), trunc(orDash(name), 18), trunc(orDash(ips), 15),
			trunc(orDash(strings.Join(a.Protocols, ",")), 12), orDash(strings.Join(a.Roles, ",")))
	})
	return assetHead, lines, fmt.Sprintf("%d assets — enter for details", len(as))
}

// detailView lists every field, value, source and confidence of one asset.
func (m *Model) detailView(h int) string {
	a := m.detail
	if a == nil {
		return box(focusPane, "Asset", nil, m.width, h)
	}
	kv := func(k, v string) string { return fmt.Sprintf("%-11s %s", k, orDash(v)) }
	ident := a.MAC
	if ident == "" {
		ident = "IP " + a.IP
	}
	switch {
	case a.Router:
		ident += "  (router: hints for addresses behind it are separate IP assets)"
	case a.Behind != "":
		ident += "  (seen through router " + a.Behind + ")"
	}
	if a.Parent != "" {
		ident += "  behind gateway " + a.Parent
	}
	u16s := func(v []uint16) string {
		var s []string
		for _, x := range v {
			s = append(s, fmt.Sprint(x))
		}
		return strings.Join(s, ",")
	}
	lines := []string{
		kv("identity", ident), kv("ips", strings.Join(a.IPs, ", ")), kv("protocols", strings.Join(a.Protocols, ", ")),
		kv("roles", strings.Join(a.Roles, ", ")), kv("vlans", u16s(a.VLANs)), kv("sessions", u16s(a.Sessions)),
		kv("seen", a.FirstSeen.Format("2006-01-02 15:04:05")+" – "+a.LastSeen.Format("2006-01-02 15:04:05")), "",
		dim.Render(fmt.Sprintf("%-16s %4s %6s %-8s %-28s %s", "FIELD", "CONF", "COUNT", "LAST", "SOURCES", "VALUE")),
	}
	fields := slices.Sorted(maps.Keys(a.Fields))
	for _, f := range fields {
		for j, v := range a.Fields[f] {
			name := f
			if j > 0 {
				name = ""
			}
			lines = append(lines, fmt.Sprintf("%-16s %4d %6d %-8s %-28s %s", trunc(name, 16), v.Confidence, v.Count,
				v.LastSeen.Format("15:04:05"), trunc(strings.Join(v.Sources, ","), 28), v.Value))
		}
	}
	rows := max(0, h-3)
	m.detailTop = max(0, min(m.detailTop, len(lines)-rows))
	return box(focusPane, "Asset "+a.Key, lines[m.detailTop:], m.width, h)
}

// trunc cuts s to w runes, marking the cut.
func trunc(s string, w int) string {
	if r := []rune(s); len(r) > w {
		return string(r[:w-1]) + "…"
	}
	return s
}

func humanBytes(n uint64) string {
	f := float64(n)
	for _, u := range []string{"B", "kB", "MB", "GB"} {
		if f < 1000 {
			if u == "B" {
				return fmt.Sprintf("%d B", n)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return fmt.Sprintf("%.1f TB", f)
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
	verb := map[promptKind]string{promptSave: "Save config to", promptLoad: "Load config from",
		promptFilter: "Filter by protocol (comma-separated, empty = all)"}[m.prompt]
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
