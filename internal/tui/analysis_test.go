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

var plcMAC = net.HardwareAddr{0x00, 0x80, 0xf4, 0x00, 0x00, 0x02}

// plantPcap: a DNS exchange and a Modbus Read Device Identification
// exchange, ERSPAN-encapsulated.
func plantPcap(t *testing.T) string {
	dns := func(resp bool) []byte {
		m := &layers.DNS{ID: 9, QR: resp, Questions: []layers.DNSQuestion{{Name: []byte("historian.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
		b := gopacket.NewSerializeBuffer()
		if err := m.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	mbap := func(pdu ...byte) []byte { return append([]byte{0, 1, 0, 0, 0, byte(1 + len(pdu)), 1}, pdu...) }
	devID := []byte{43, 14, 1, 0x81, 0, 0, 3}
	for i, v := range []string{"Schneider Electric", "BMX P34 2020", "v2.70"} {
		devID = append(append(devID, byte(i), byte(len(v))), v...)
	}
	scada, plc, dnsIP := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.20"), net.ParseIP("10.0.0.53")
	scadaMAC, dnsMAC := net.HardwareAddr{0, 0, 0x0c, 0, 0, 1}, net.HardwareAddr{0, 0x50, 0x56, 0, 0, 0x53}
	var frames [][]byte
	for i, f := range []testutil.Frame{
		{SrcMAC: scadaMAC, DstMAC: dnsMAC, SrcIP: scada, DstIP: dnsIP, Proto: "udp", SrcPort: 40000, DstPort: 53, Payload: dns(false)},
		{SrcMAC: dnsMAC, DstMAC: scadaMAC, SrcIP: dnsIP, DstIP: scada, Proto: "udp", SrcPort: 53, DstPort: 40000, Payload: dns(true)},
		{SrcMAC: scadaMAC, DstMAC: plcMAC, SrcIP: scada, DstIP: plc, Proto: "tcp", SrcPort: 50000, DstPort: 502, TCPAck: true, Payload: mbap(43, 14, 1, 0)},
		{SrcMAC: plcMAC, DstMAC: scadaMAC, SrcIP: plc, DstIP: scada, Proto: "tcp", SrcPort: 502, DstPort: 50000, TCPAck: true, Payload: mbap(devID...)},
	} {
		in := f.Build(t)
		b := make([]byte, erspan.Overhead+len(in))
		erspan.Header{Seq: uint32(i), SessionID: 2}.Put(b)
		copy(b[erspan.Overhead:], in)
		frames = append(frames, testutil.WrapOuter(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), b))
	}
	path := filepath.Join(t.TempDir(), "plant.pcap")
	testutil.WritePcap(t, path, frames...)
	return path
}

func runToEnd(t *testing.T, m *Model) {
	t.Helper()
	press(t, m, "s")
	deadline := time.Now().Add(3 * time.Second)
	for (m.running() || m.busy || len(m.log) < 4) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		m.Update(tickMsg{})
	}
	if m.running() || m.msgErr {
		t.Fatalf("session: running=%v msg=%q", m.running(), m.msg)
	}
}

func TestTabsFilterAndAssetDetail(t *testing.T) {
	cfg := config.Default()
	cfg.Mode, cfg.Recv.ReadFile = config.ModeRecv, plantPcap(t)
	m := newModel(t, cfg)
	runToEnd(t, m)

	press(t, m, "2")
	if m.tab != tabFlows || m.focus != focusLog || len(m.visibleFlows()) != 2 {
		t.Fatalf("flows tab: tab=%d focus=%d flows=%d", m.tab, m.focus, len(m.visibleFlows()))
	}
	if v := m.render(); !strings.Contains(v, "end:shutdown") || !strings.Contains(v, "0 active, 2 ended") {
		t.Fatalf("flows view:\n%s", v)
	}

	press(t, m, "/")
	typeText(t, m, "modbus")
	press(t, m, "enter")
	if m.filterText != "modbus" || len(m.visibleFlows()) != 1 || len(m.visiblePackets()) != 2 {
		t.Fatalf("filter %q flows=%d packets=%d", m.filterText, len(m.visibleFlows()), len(m.visiblePackets()))
	}
	press(t, m, "/")
	m.input.SetValue("modbus,nope")
	press(t, m, "enter")
	if !m.msgErr || m.filterText != "modbus" {
		t.Fatalf("bad filter accepted: %q %q", m.filterText, m.msg)
	}

	press(t, m, "3")
	as := m.visibleAssets()
	if len(as) != 2 { // the DNS server spoke no Modbus
		t.Fatalf("filtered assets %d", len(as))
	}
	if v := m.render(); !strings.Contains(v, "BMX P34 2020") || !strings.Contains(v, "filter: modbus") {
		t.Fatalf("assets view:\n%s", v)
	}
	i := slices.IndexFunc(as, func(a assets.Asset) bool { return a.MAC == plcMAC.String() })
	for range i {
		press(t, m, "down")
	}
	press(t, m, "enter")
	if m.overlay != overlayAsset || m.detail == nil || m.detail.MAC != plcMAC.String() {
		t.Fatalf("detail: overlay=%d %+v", m.overlay, m.detail)
	}
	v := m.render()
	for _, want := range []string{"firmware_version", "v2.70", "modbus.devid.", "vendor", "oui", "modbus-server", "10.0.0.20"} {
		if !strings.Contains(v, want) {
			t.Errorf("detail lacks %q:\n%s", want, v)
		}
	}
	press(t, m, "esc")
	if m.overlay != overlayNone {
		t.Fatal("esc should close the detail")
	}

	press(t, m, "/")
	m.input.SetValue("")
	press(t, m, "enter")
	if m.filter != nil || len(m.visibleAssets()) != 3 {
		t.Fatalf("clear filter: %v %d", m.filter, len(m.visibleAssets()))
	}
	press(t, m, "1")
	if v := m.render(); m.tab != tabPackets || !strings.Contains(v, "4 records") {
		t.Fatalf("packets tab:\n%s", v)
	}
}

func TestTabsIgnoredInSendMode(t *testing.T) {
	m := newModel(t, config.Default())
	press(t, m, "3", "/")
	if m.tab != tabPackets || m.overlay != overlayNone {
		t.Fatalf("tab=%d overlay=%d", m.tab, m.overlay)
	}
}

func TestRenderFitsWithAnalysisTabs(t *testing.T) {
	long := strings.Repeat("x", 600)
	fl := analysis.FlowRecord{Event: "end", Reason: "shutdown", Transport: "tcp", Client: "[2001:db8:aaaa:bbbb::1]:50000",
		Server: "[2001:db8:aaaa:bbbb::2]:443", App: "tls", Matched: 3, RTTAvg: time.Millisecond}
	a := assets.Asset{Key: "00:00:0c:00:00:01/bacnet:65535:" + long, MAC: "00:00:0c:00:00:01", Router: true,
		IPs: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, Roles: []string{long}, Protocols: []string{"tls", "dns"},
		Fields: map[string][]assets.Value{"fingerprint": {{Value: long, Sources: []string{"tls.npf"}, Confidence: 60, Count: 1}}}}
	for _, sz := range [][2]int{{240, 50}, {120, 40}, {80, 24}, {60, 20}} {
		cfg := config.Default()
		cfg.Mode = config.ModeRecv
		m := newModel(t, cfg)
		m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		m.ended, m.assetSnap, m.focus, m.filterText = []analysis.FlowRecord{fl}, []assets.Asset{a}, focusLog, "tls"
		m.excl, _ = macfilter.Open(filepath.Join(t.TempDir(), strings.Repeat("dir/", 100), "x.txt"))
		m.exclWarns = []string{long}
		for _, tb := range []tab{tabPackets, tabFlows, tabAssets} {
			for _, ov := range []overlay{overlayNone, overlayAsset, overlayPrompt, overlayExclude} {
				m.tab, m.overlay, m.detail, m.prompt = tb, ov, &a, promptFilter
				lines := strings.Split(m.render(), "\n")
				if len(lines) > sz[1] {
					t.Errorf("%v tab %d overlay %d: %d lines > %d", sz, tb, ov, len(lines), sz[1])
				}
				for i, l := range lines {
					if w := lipgloss.Width(l); w > sz[0] {
						t.Errorf("%v tab %d overlay %d line %d: width %d > %d", sz, tb, ov, i, w, sz[0])
					}
				}
			}
		}
	}
}

func TestWiden(t *testing.T) {
	for _, c := range []struct {
		avail int
		want  []int
	}{
		{10, []int{4, 4, 2}},   // narrower than the minimum: unchanged
		{17, []int{7, 6, 2}},   // 5 spare: 2+2, then the second column is full
		{100, []int{10, 6, 2}}, // capped; the rest is left to the last column
	} {
		if got := widen([]int{4, 4, 2}, []int{10, 6, 0}, c.avail); !slices.Equal(got, c.want) {
			t.Errorf("avail %d: %v, want %v", c.avail, got, c.want)
		}
	}
	// A last column with a max of its own shares the spare room.
	if got := widen([]int{4, 4, 2}, []int{10, 10, 10}, 20); !slices.Equal(got, []int{7, 7, 4}) {
		t.Errorf("growable last column: %v", got)
	}
}

// Variable-width columns grow with the terminal and stay aligned with their
// headers.
func TestColumnsWidenWithTerminal(t *testing.T) {
	client, server := "[2001:db8:aaaa:bbbb::1]:50000", "[2001:db8:aaaa:bbbb::2]:443"
	vendor := "Philips Medical Systems"
	cfg := config.Default()
	cfg.Mode, cfg.UI.Columns = config.ModeRecv, []string{"src_ip", "dst_ip", "protocol", "info"}
	m := newModel(t, cfg)
	m.log = []receiver.Record{{SrcIP: "2001:db8:aaaa:bbbb::1", DstIP: "2001:db8:aaaa:bbbb::2", Protocol: "TCP"}}
	m.ended = []analysis.FlowRecord{{Event: "end", Reason: "fin", Transport: "tcp", Client: client, Server: server, App: "tls"}}
	m.assetSnap = []assets.Asset{{Key: "00:09:fb:00:00:01", MAC: "00:09:fb:00:00:01", Roles: []string{"hl7-sender", "dicom-scu:ct-image"},
		Fields: map[string][]assets.Value{"vendor": {{Value: vendor, Confidence: 80}}}}}
	aligned := func(head, row, title, val string) bool {
		return strings.Index(head, title) == strings.Index(row, val) && strings.Index(row, val) >= 0
	}
	for _, w := range []int{100, 220} {
		m.Update(tea.WindowSizeMsg{Width: w, Height: 40})
		wide := w > 200
		head, rows, _ := m.flowLines(5)
		if strings.Contains(rows[0], client) != wide || wide && !aligned(head, rows[0], "SERVER", server) {
			t.Errorf("width %d flows:\n%s\n%s", w, head, rows[0])
		}
		head, rows, _ = m.assetLines(5)
		if strings.Contains(rows[0], vendor) != wide || wide && !aligned(head, rows[0], "MODEL", "-") ||
			wide && (lipgloss.Width(head) > m.innerWidth() || lipgloss.Width(rows[0]) > m.innerWidth()) {
			t.Errorf("width %d assets:\n%s\n%s", w, head, rows[0])
		}
		head, rows, _ = m.packetLines(5)
		if wide && !aligned(head, rows[0], "DST IP", "2001:db8:aaaa:bbbb::2") || wide && !aligned(head, rows[0], "PROTO", "TCP") {
			t.Errorf("width %d packets:\n%s\n%s", w, head, rows[0])
		}
	}
}

// Columns grow only as far as their content, and don't shrink back.
func TestColumnsFitContent(t *testing.T) {
	cfg := config.Default()
	cfg.Mode, cfg.UI.Columns = config.ModeRecv, []string{"src_ip", "dst_ip", "info"}
	m := newModel(t, cfg)
	m.Update(tea.WindowSizeMsg{Width: 220, Height: 40})
	gap := func() int {
		head, _, _ := m.packetLines(5)
		return strings.Index(head, "DST IP") - strings.Index(head, "SRC IP")
	}
	v4 := receiver.Record{SrcIP: "10.0.0.1", DstIP: "10.0.0.2"}
	m.log = []receiver.Record{v4}
	if g := gap(); g != 16 {
		t.Fatalf("IPv4 only: SRC IP column %d wide, want the minimum 15", g-1)
	}
	m.log = append(m.log, receiver.Record{SrcIP: "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1", DstIP: "::1"})
	if g := gap(); g != 36 {
		t.Fatalf("IPv6: SRC IP column %d wide, want 35", g-1)
	}
	m.log = []receiver.Record{v4}
	if g := gap(); g != 36 {
		t.Fatalf("column shrank back to %d", g-1)
	}
}
