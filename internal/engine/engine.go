// Package engine is the single control surface for every front-end (headless
// CLI, TUI, and the future web UI). Nothing below this package knows about UIs;
// nothing above it touches capture, sockets or pipelines directly.
package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/assets"
	"erspan-generator/internal/config"
	"erspan-generator/internal/macfilter"
	"erspan-generator/internal/receiver"
	"erspan-generator/internal/sender"
)

type State string

const (
	StateStopped State = "stopped"
	StateRunning State = "running"
)

// Status is a JSON-serialisable snapshot of the manager.
type Status struct {
	Mode          config.Mode     `json:"mode"`
	State         State           `json:"state"`
	Error         string          `json:"error,omitempty"` // why the last run failed to start or ended
	StartedAt     time.Time       `json:"started_at,omitzero"`
	SendInfo      *sender.Info    `json:"send_info,omitempty"`
	Send          *sender.Stats   `json:"send,omitempty"`
	RecvInfo      *receiver.Info  `json:"recv_info,omitempty"`
	Recv          *receiver.Stats `json:"recv,omitempty"`
	EventsDropped uint64          `json:"events_dropped"` // records not delivered to slow subscribers
}

type EventKind string

const (
	EventRecord EventKind = "record"
	EventFlow   EventKind = "flow"
	EventState  EventKind = "state"
)

type Event struct {
	Kind   EventKind            `json:"kind"`
	Record *receiver.Record     `json:"record,omitempty"`
	Flow   *analysis.FlowRecord `json:"flow,omitempty"`
	Status *Status              `json:"status,omitempty"`
}

var ErrRunning = errors.New("engine: stop the current session first")

type Manager struct {
	startMu   sync.Mutex // serialises Start
	mu        sync.Mutex
	cfg       config.Config
	state     State
	err       string
	startedAt time.Time
	cancel    context.CancelFunc
	done      chan struct{}
	snd       *sender.Sender     // current or last send session
	rcv       *receiver.Receiver // current or last recv session
	lastMode  config.Mode        // mode of snd/rcv

	exclMu      sync.Mutex // serialises exclusion-file edits
	exclDefault string     // exclusion file when the config names none

	subMu   sync.RWMutex
	subs    map[int]chan Event
	nextSub int
	dropped atomic.Uint64
}

func NewManager(cfg config.Config) *Manager {
	done := make(chan struct{})
	close(done)
	return &Manager{cfg: cfg, state: StateStopped, done: done, subs: map[int]chan Event{}}
}

func (m *Manager) Config() config.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// SetConfig replaces the configuration. The new config is not validated here
// (a UI may hold work-in-progress values); Start validates.
func (m *Manager) SetConfig(cfg config.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateRunning {
		return ErrRunning
	}
	m.cfg = cfg
	return nil
}

// Start opens and runs a session for the configured mode.
func (m *Manager) Start() error {
	m.startMu.Lock()
	defer m.startMu.Unlock()
	m.mu.Lock()
	if m.state == StateRunning {
		m.mu.Unlock()
		return ErrRunning
	}
	cfg := m.cfg
	m.mu.Unlock()

	if err := cfg.Validate(); err != nil {
		m.fail(err)
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var run func(context.Context) error
	var snd *sender.Sender
	var rcv *receiver.Receiver
	var err error
	switch cfg.Mode {
	case config.ModeSend:
		snd, err = sender.Open(ctx, cfg.Send)
		if snd != nil {
			run = snd.Run
		}
	case config.ModeRecv:
		rcv, err = receiver.Open(cfg.Recv, cfg.Analysis, receiver.Sinks{Record: m.emitRecord, Flow: m.emitFlow})
		if rcv != nil {
			run = rcv.Run
			m.loadExclusions(rcv, cfg)
		}
	}
	if err != nil {
		cancel()
		m.fail(err)
		return err
	}

	done := make(chan struct{})
	m.mu.Lock()
	m.state, m.err, m.startedAt = StateRunning, "", time.Now()
	m.cancel, m.done = cancel, done
	m.snd, m.rcv, m.lastMode = snd, rcv, cfg.Mode
	m.mu.Unlock()
	m.broadcastState()

	go func() {
		err := run(ctx)
		m.mu.Lock()
		m.state = StateStopped
		if err != nil {
			m.err = err.Error()
		}
		m.mu.Unlock()
		cancel()
		close(done)
		m.broadcastState()
	}()
	return nil
}

func (m *Manager) fail(err error) {
	m.mu.Lock()
	m.err = err.Error()
	m.mu.Unlock()
	m.broadcastState()
}

// Stop ends the running session and waits for it to finish. It is a no-op
// when stopped.
func (m *Manager) Stop() error {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	<-done
	return nil
}

// Done is closed when the current session ends (immediately if stopped).
func (m *Manager) Done() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.done
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	st := Status{Mode: m.cfg.Mode, State: m.state, Error: m.err, StartedAt: m.startedAt}
	snd, rcv, last := m.snd, m.rcv, m.lastMode
	m.mu.Unlock()
	st.EventsDropped = m.dropped.Load()
	// Stats of the current/last session for the displayed mode.
	if last == st.Mode {
		if snd != nil {
			info, s := snd.Info(), snd.Stats()
			st.SendInfo, st.Send = &info, &s
		}
		if rcv != nil {
			info, s := rcv.Info(), rcv.Stats()
			st.RecvInfo, st.Recv = &info, &s
		}
	}
	return st
}

// recv returns the current or last receive session, if any.
func (m *Manager) recv() *receiver.Receiver {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rcv
}

// Flows returns up to limit active flows (0 = all) of the current receive
// session, most recent first. Ended flows arrive as EventFlow.
func (m *Manager) Flows(limit int) []analysis.FlowRecord {
	if r := m.recv(); r != nil {
		return r.Flows(limit)
	}
	return nil
}

// Assets returns the asset inventory of the current or last receive
// session (nil if none, or analysis is off). It is a query, not an event
// stream: UIs poll it.
func (m *Manager) Assets() []assets.Asset {
	if r := m.recv(); r != nil && r.Assets() != nil {
		return r.Assets().Snapshot()
	}
	return nil
}

// SetMACExcludeDefault sets the MAC exclusion file used when the config's
// analysis.mac_exclude_file is empty ("" = none). Front-ends set the
// per-user default; library users and tests get no exclusions unless asked.
func (m *Manager) SetMACExcludeDefault(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exclDefault = path
}

func (m *Manager) exclPath(cfg config.Config) string {
	if cfg.Analysis.MACExcludeFile != "" {
		return cfg.Analysis.MACExcludeFile
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exclDefault
}

// loadExclusions applies the exclusion file to a new receive session,
// creating it from the seed if it does not exist. Problems are warnings:
// the session runs regardless.
func (m *Manager) loadExclusions(rcv *receiver.Receiver, cfg config.Config) {
	path := m.exclPath(cfg)
	if path == "" || rcv.Assets() == nil {
		return
	}
	m.exclMu.Lock()
	defer m.exclMu.Unlock()
	f, err := macfilter.Open(path)
	if err != nil {
		rcv.Warn("MAC exclusions: " + err.Error())
		return
	}
	if !f.Exists {
		if err := f.Save(); err != nil {
			rcv.Warn("MAC exclusions: creating " + path + ": " + err.Error())
		}
	}
	l, warns := f.List()
	for _, w := range warns {
		rcv.Warn("MAC exclusions: " + path + ": " + w)
	}
	rcv.Assets().SetExclusions(l)
}

// MACExclusions reads the MAC exclusion file (the seed if it does not exist
// yet).
func (m *Manager) MACExclusions() (*macfilter.File, error) {
	path := m.exclPath(m.Config())
	if path == "" {
		return nil, errors.New("no MAC exclusion file configured")
	}
	return macfilter.Open(path)
}

// UpdateMACExclusions re-reads the MAC exclusion file, applies edit and
// saves it (edit nil: only re-read, e.g. after an external edit), then
// applies the list to the inventory of the current or last receive session:
// newly excluded devices are purged from it. It returns the file and the
// warnings for invalid entries.
func (m *Manager) UpdateMACExclusions(edit func(*macfilter.File) error) (*macfilter.File, []string, error) {
	m.exclMu.Lock()
	defer m.exclMu.Unlock()
	f, err := m.MACExclusions()
	if err != nil {
		return nil, nil, err
	}
	if edit != nil {
		if err := edit(f); err != nil {
			return f, nil, err
		}
		if err := f.Save(); err != nil {
			return f, nil, err
		}
	}
	l, warns := f.List()
	if r := m.recv(); r != nil && r.Assets() != nil {
		r.Assets().SetExclusions(l)
	}
	return f, warns, nil
}

// Subscribe returns a channel of events and a function to unsubscribe (which
// closes the channel). Delivery never blocks the data path: when the channel
// is full, events are dropped and counted in Status.EventsDropped.
func (m *Manager) Subscribe(buf int) (<-chan Event, func()) {
	ch := make(chan Event, buf)
	m.subMu.Lock()
	id := m.nextSub
	m.nextSub++
	m.subs[id] = ch
	m.subMu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			m.subMu.Lock()
			delete(m.subs, id)
			m.subMu.Unlock()
			close(ch)
		})
	}
}

func (m *Manager) emitRecord(r receiver.Record) {
	m.publish(Event{Kind: EventRecord, Record: &r})
}

func (m *Manager) emitFlow(f analysis.FlowRecord) {
	m.publish(Event{Kind: EventFlow, Flow: &f})
}

func (m *Manager) broadcastState() {
	st := m.Status()
	m.publish(Event{Kind: EventState, Status: &st})
}

func (m *Manager) publish(ev Event) {
	m.subMu.RLock()
	defer m.subMu.RUnlock()
	for _, ch := range m.subs {
		select {
		case ch <- ev:
		default:
			m.dropped.Add(1)
		}
	}
}

// Rates returns packets/s and bits/s between two snapshots of the same
// session (send: transmitted; recv: decoded).
func Rates(prev, cur Status) (pps, bps float64) {
	var p0, p1, b0, b1 uint64
	var t0, t1 time.Time
	switch {
	case prev.Send != nil && cur.Send != nil:
		p0, p1, b0, b1, t0, t1 = prev.Send.Sent, cur.Send.Sent, prev.Send.SentBytes, cur.Send.SentBytes, prev.Send.At, cur.Send.At
	case prev.Recv != nil && cur.Recv != nil:
		p0, p1, b0, b1, t0, t1 = prev.Recv.Decoded, cur.Recv.Decoded, prev.Recv.DecodedBytes, cur.Recv.DecodedBytes, prev.Recv.At, cur.Recv.At
	default:
		return 0, 0
	}
	dt := t1.Sub(t0).Seconds()
	if dt <= 0 || p1 < p0 || b1 < b0 {
		return 0, 0
	}
	return float64(p1-p0) / dt, float64(b1-b0) * 8 / dt
}
