package engine

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"erspan-generator/internal/config"
	"erspan-generator/internal/erspan"
	"erspan-generator/internal/macfilter"
	"erspan-generator/internal/receiver"
	"erspan-generator/internal/sender"
	"erspan-generator/internal/testutil"
)

func erspanFrames(t *testing.T, n int) [][]byte {
	in := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 1, DstPort: 2}.Build(t)
	var out [][]byte
	for i := 0; i < n; i++ {
		b := make([]byte, erspan.Overhead+len(in))
		erspan.Header{Seq: uint32(i), SessionID: 3}.Put(b)
		copy(b[erspan.Overhead:], in)
		out = append(out, testutil.WrapOuter(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), b))
	}
	return out
}

func recvConfig(path string) config.Config {
	c := config.Default()
	c.Mode = config.ModeRecv
	c.Recv.ReadFile = path
	return c
}

func waitDone(t *testing.T, m *Manager) {
	t.Helper()
	select {
	case <-m.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("session did not finish")
	}
}

func TestRecvFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.pcap")
	testutil.WritePcap(t, path, erspanFrames(t, 3)...)
	m := NewManager(recvConfig(path))
	ch, unsub := m.Subscribe(100)
	defer unsub()

	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	waitDone(t, m)
	st := m.Status()
	if st.State != StateStopped || st.Error != "" || st.Recv == nil || st.Recv.Decoded != 3 || st.RecvInfo.File != path {
		t.Fatalf("status: %+v", st)
	}

	var recs, states int
	timeout := time.After(time.Second)
	for recs < 3 || states < 2 {
		select {
		case ev := <-ch:
			switch ev.Kind {
			case EventRecord:
				recs++
			case EventState:
				states++
			}
		case <-timeout:
			t.Fatalf("got %d records, %d state events", recs, states)
		}
	}
	if _, err := json.Marshal(st); err != nil {
		t.Fatal(err)
	}
}

func TestStartValidationError(t *testing.T) {
	m := NewManager(config.Default()) // send mode with no interface/destination
	if err := m.Start(); err == nil {
		t.Fatal("want error")
	}
	if st := m.Status(); st.State != StateStopped || st.Error == "" {
		t.Fatalf("status: %+v", st)
	}
}

func TestSlowSubscriberDropsNotBlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.pcap")
	testutil.WritePcap(t, path, erspanFrames(t, 50)...)
	m := NewManager(recvConfig(path))
	_, unsub := m.Subscribe(0) // never read
	defer unsub()
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	waitDone(t, m)
	if st := m.Status(); st.Recv.Decoded != 50 || st.EventsDropped < 50 {
		t.Fatalf("status: %+v", st)
	}
}

// TestRunningLifecycle uses a FIFO so the "file" stays open until we stop.
func TestRunningLifecycle(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "live.pcap")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	writerReady := make(chan *os.File)
	go func() {
		f, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			close(writerReady)
			return
		}
		w := pcapgo.NewWriter(f)
		_ = w.WriteFileHeader(65535, layers.LinkTypeEthernet)
		fr := erspanFrames(t, 1)[0]
		_ = w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(fr), Length: len(fr)}, fr)
		writerReady <- f
	}()

	m := NewManager(recvConfig(fifo))
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	w := <-writerReady
	if w == nil {
		t.Fatal("fifo writer failed")
	}
	if m.Status().State != StateRunning {
		t.Fatal("want running")
	}
	if err := m.Start(); !errors.Is(err, ErrRunning) {
		t.Fatalf("second start: %v", err)
	}
	if err := m.SetConfig(config.Default()); !errors.Is(err, ErrRunning) {
		t.Fatalf("SetConfig while running: %v", err)
	}
	// A FIFO read blocks in libpcap, so end the "capture" from the writer side.
	w.Close()
	waitDone(t, m)
	if st := m.Status(); st.State != StateStopped || st.Recv.Decoded != 1 {
		t.Fatalf("status: %+v", st)
	}
	if err := m.Stop(); err != nil { // no-op when stopped
		t.Fatal(err)
	}
	if err := m.SetConfig(config.Default()); err != nil {
		t.Fatal(err)
	}
	// Stats from the recv session are not shown under send mode.
	if st := m.Status(); st.Recv != nil || st.Mode != config.ModeSend {
		t.Fatalf("status after mode change: %+v", st)
	}
}

func TestRates(t *testing.T) {
	t0 := time.Now()
	a := Status{Send: &sender.Stats{At: t0, Sent: 100, SentBytes: 1000}}
	b := Status{Send: &sender.Stats{At: t0.Add(2 * time.Second), Sent: 300, SentBytes: 3000}}
	if pps, bps := Rates(a, b); pps != 100 || bps != 8000 {
		t.Fatalf("send rates %v %v", pps, bps)
	}
	c := Status{Recv: &receiver.Stats{At: t0, Decoded: 10, DecodedBytes: 10}}
	d := Status{Recv: &receiver.Stats{At: t0.Add(time.Second), Decoded: 20, DecodedBytes: 110}}
	if pps, bps := Rates(c, d); pps != 10 || bps != 800 {
		t.Fatalf("recv rates %v %v", pps, bps)
	}
	if pps, _ := Rates(a, d); pps != 0 {
		t.Fatal("mixed modes should yield 0")
	}
}

func TestFlowAndAssetQueries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.pcap")
	testutil.WritePcap(t, path, erspanFrames(t, 3)...)
	m := NewManager(recvConfig(path))
	if m.Assets() != nil || m.Flows(0) != nil {
		t.Fatal("queries before any session should be empty")
	}
	ch, unsub := m.Subscribe(100)
	defer unsub()
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	waitDone(t, m)
	as := m.Assets() // the last session's inventory survives the session
	if len(as) != 1 || as[0].MAC != testutil.MACA.String() || as[0].Best("mac_randomized") != "true" {
		t.Fatalf("assets %+v", as)
	}
	if fs := m.Flows(0); len(fs) != 0 {
		t.Fatalf("flows are flushed at session end: %+v", fs)
	}
	for {
		select {
		case ev := <-ch:
			if ev.Kind == EventFlow {
				if ev.Flow.Event != "end" || ev.Flow.Reason != "shutdown" || ev.Flow.ClientPkts+ev.Flow.ServerPkts != 3 {
					t.Fatalf("flow %+v", ev.Flow)
				}
				if _, err := json.Marshal(as); err != nil {
					t.Fatal(err)
				}
				return
			}
		case <-time.After(time.Second):
			t.Fatal("no flow event")
		}
	}
}

func TestMACExclusions(t *testing.T) {
	pcap := filepath.Join(t.TempDir(), "in.pcap")
	testutil.WritePcap(t, pcap, erspanFrames(t, 3)...)
	m := NewManager(recvConfig(pcap))
	if _, err := m.MACExclusions(); err == nil {
		t.Fatal("no file configured: want an error")
	}
	run := func() {
		t.Helper()
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
		waitDone(t, m)
	}
	run() // no exclusion file: nothing created, nothing excluded
	if len(m.Assets()) != 1 {
		t.Fatal("asset missing")
	}

	def := filepath.Join(t.TempDir(), "erspan", "mac-exclude.txt")
	m.SetMACExcludeDefault(def)
	run()
	if b, err := os.ReadFile(def); err != nil || string(b) != macfilter.Seed {
		t.Fatalf("seed not created: %v %q", err, b)
	}
	if len(m.Assets()) != 1 {
		t.Fatal("seed excluded the test MAC")
	}

	// An edit applies to the last session's inventory at once.
	f, warns, err := m.UpdateMACExclusions(func(f *macfilter.File) error { return f.Add("02:00:00:*") })
	if err != nil || len(warns) != 0 || len(f.Entries()) != 2 {
		t.Fatalf("update: %v %v %v", err, warns, f.Entries())
	}
	if as := m.Assets(); len(as) != 0 {
		t.Fatalf("excluded asset still listed: %+v", as)
	}

	// Next session: applied from the start; invalid lines are warnings.
	os.WriteFile(def, []byte("02:00:00:*\nzz:*\n"), 0o644)
	run()
	ws := m.Status().RecvInfo.Warnings
	if len(m.Assets()) != 0 || len(ws) != 1 || !strings.Contains(ws[0], "line 2: ") {
		t.Fatalf("assets %d warnings %v", len(m.Assets()), ws)
	}

	// The config's file wins over the default.
	cfg := m.Config()
	cfg.Analysis.MACExcludeFile = filepath.Join(t.TempDir(), "own.txt")
	m.SetConfig(cfg)
	run()
	if _, err := os.Stat(cfg.Analysis.MACExcludeFile); err != nil || len(m.Assets()) != 1 {
		t.Fatalf("config path: %v, %d assets", err, len(m.Assets()))
	}
}
