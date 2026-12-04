package analysis

import (
	"container/list"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const (
	closeGrace     = 5 * time.Second  // ended TCP flows absorb trailing ACKs this long
	pendingTimeout = 30 * time.Second // unanswered requests expire after this
	maxPending     = 1024             // outstanding requests tracked per flow / globally
	maxTags        = 64               // distinct summary tags kept per flow
	overflowTag    = "…other"
)

// FlowKey identifies a conversation; A <= B canonically.
type FlowKey struct {
	Session   uint16
	VLAN      uint16
	Transport Transport
	A, B      netip.AddrPort
}

func newKey(pk *Packet) FlowKey {
	a := netip.AddrPortFrom(pk.SrcIP, pk.SrcPort)
	b := netip.AddrPortFrom(pk.DstIP, pk.DstPort)
	if b.Compare(a) < 0 {
		a, b = b, a
	}
	return FlowKey{Session: pk.Session, VLAN: pk.VLAN, Transport: pk.Transport, A: a, B: b}
}

type dirStats struct {
	pkts, bytes         uint64
	nextSeq             uint32
	seqKnown            bool
	retrans, outOfOrder uint64
	fin                 bool
}

// Flow is per-conversation state. Parsers may read it and keep private state
// via State; everything else is maintained by the FlowTable.
type Flow struct {
	Protocol    string // sticky application protocol ("" = undetected)
	stickyFails int

	id               uint64
	key              FlowKey
	clientIP         netip.Addr
	clientPort       uint16
	direction        string // how the client was determined: syn, port, first
	first, last      time.Time
	dir              [2]dirStats // 0: client→server, 1: server→client
	flags            uint8
	syn, synAck      bool
	rst              bool
	closedAt         time.Time
	lossAtStart      uint64
	app              string
	appConf          int
	tags             map[string]int
	pending          map[string]time.Time
	matched, orphans uint64
	unanswered       uint64
	rttMin, rttMax   time.Duration
	rttSum           time.Duration
	lastEmit         time.Time
	elem             *list.Element
	idle             *list.List

	state map[string]any // per-parser state, keyed by parser name
}

func (f *Flow) isClient(ip netip.Addr, port uint16) bool {
	return ip == f.clientIP && port == f.clientPort
}

// State returns the parser-private state for name, creating it with init on
// first use.
func (f *Flow) State(name string, init func() any) any {
	if f.state == nil {
		f.state = map[string]any{}
	}
	s, ok := f.state[name]
	if !ok {
		s = init()
		f.state[name] = s
	}
	return s
}

func (f *Flow) closed() bool { return !f.closedAt.IsZero() }

func (f *Flow) tag(t string) {
	if f.tags == nil {
		f.tags = map[string]int{}
	}
	if _, ok := f.tags[t]; !ok && len(f.tags) >= maxTags {
		t = overflowTag
	}
	f.tags[t]++
}

// FlowRecord is the JSON-serialisable view of a flow.
type FlowRecord struct {
	ID              uint64         `json:"id"`
	Event           string         `json:"event"`            // update | end
	Reason          string         `json:"reason,omitempty"` // fin, rst, idle, evicted, shutdown
	Session         uint16         `json:"session_id"`
	VLAN            uint16         `json:"vlan"`
	Transport       string         `json:"transport"`
	Client          string         `json:"client"`
	Server          string         `json:"server"`
	Direction       string         `json:"direction"` // how client/server was inferred
	First           time.Time      `json:"first"`
	Last            time.Time      `json:"last"`
	ClientPkts      uint64         `json:"client_pkts"`
	ClientBytes     uint64         `json:"client_bytes"`
	ServerPkts      uint64         `json:"server_pkts"`
	ServerBytes     uint64         `json:"server_bytes"`
	TCPFlags        string         `json:"tcp_flags,omitempty"`
	Handshake       bool           `json:"handshake,omitempty"`
	Retransmissions uint64         `json:"retransmissions,omitempty"`
	OutOfOrder      uint64         `json:"out_of_order,omitempty"`
	ERSPANLoss      uint64         `json:"erspan_loss,omitempty"`
	App             string         `json:"app,omitempty"`
	AppConfidence   int            `json:"app_confidence,omitempty"`
	Summary         map[string]int `json:"summary,omitempty"`
	Matched         uint64         `json:"txn_matched,omitempty"`
	Unanswered      uint64         `json:"txn_unanswered,omitempty"`
	Orphans         uint64         `json:"txn_orphan_responses,omitempty"`
	RTTMin          time.Duration  `json:"rtt_min,omitempty"`
	RTTAvg          time.Duration  `json:"rtt_avg,omitempty"`
	RTTMax          time.Duration  `json:"rtt_max,omitempty"`
}

// FlowConfig tunes the table.
type FlowConfig struct {
	TCPIdle, UDPIdle, ActiveTimeout time.Duration
	MaxFlows                        int
}

type globalTxn struct {
	at   time.Time
	flow *Flow
}

// FlowTable tracks flows. All methods are safe for concurrent use; the
// Analyzer holds mu across a whole frame so parsers can use Flow freely.
type FlowTable struct {
	mu       sync.Mutex
	cfg      FlowConfig
	emit     func(FlowRecord)
	flows    map[FlowKey]*Flow
	tcp, udp *list.List // front = most recently seen
	global   map[string]globalTxn
	loss     map[uint16]uint64 // cumulative ERSPAN loss per session
	now      time.Time
	nextID   uint64
	lastScan time.Time
	evicted  uint64
}

func NewFlowTable(cfg FlowConfig, emit func(FlowRecord)) *FlowTable {
	if emit == nil {
		emit = func(FlowRecord) {}
	}
	return &FlowTable{
		cfg: cfg, emit: emit, flows: map[FlowKey]*Flow{}, tcp: list.New(), udp: list.New(),
		global: map[string]globalTxn{}, loss: map[uint16]uint64{},
	}
}

// lookup finds or creates the flow for pk, updates counters and TCP state,
// and sets pk.Flow. Caller holds mu.
func (t *FlowTable) lookup(pk *Packet) *Flow {
	t.advance(pk.Time)
	k := newKey(pk)
	f := t.flows[k]
	newSYN := pk.TCP != nil && pk.TCP.SYN && !pk.TCP.ACK
	if f != nil && f.closed() && (newSYN || pk.Time.Sub(f.closedAt) > closeGrace) {
		t.remove(f)
		f = nil
	}
	if f == nil {
		if len(t.flows) >= t.cfg.MaxFlows {
			t.evictOldest()
		}
		f = t.create(k, pk)
	}
	f.last = pk.Time
	f.idle.MoveToFront(f.elem)
	pk.Flow = f

	d := 1
	if f.isClient(pk.SrcIP, pk.SrcPort) {
		d = 0
	}
	ds := &f.dir[d]
	ds.pkts++
	ds.bytes += uint64(pk.wireLen())
	if pk.TCP != nil && !f.closed() {
		t.tcpState(f, ds, pk, d)
	}
	return f
}

func (t *FlowTable) create(k FlowKey, pk *Packet) *Flow {
	t.nextID++
	f := &Flow{id: t.nextID, key: k, first: pk.Time, lastEmit: pk.Time, lossAtStart: t.loss[k.Session]}
	switch {
	case pk.TCP != nil && pk.TCP.SYN && !pk.TCP.ACK:
		f.clientIP, f.clientPort, f.direction = pk.SrcIP, pk.SrcPort, "syn"
	case pk.TCP != nil && pk.TCP.SYN && pk.TCP.ACK:
		f.clientIP, f.clientPort, f.direction = pk.DstIP, pk.DstPort, "syn"
	case pk.SrcPort > pk.DstPort:
		f.clientIP, f.clientPort, f.direction = pk.SrcIP, pk.SrcPort, "port"
	case pk.DstPort > pk.SrcPort:
		f.clientIP, f.clientPort, f.direction = pk.DstIP, pk.DstPort, "port"
	default:
		f.clientIP, f.clientPort, f.direction = pk.SrcIP, pk.SrcPort, "first"
	}
	f.idle = t.udp
	if k.Transport == TransportTCP {
		f.idle = t.tcp
	}
	f.elem = f.idle.PushFront(f)
	t.flows[k] = f
	return f
}

func (t *FlowTable) tcpState(f *Flow, ds *dirStats, pk *Packet, d int) {
	tcp := pk.TCP
	f.flags |= tcpFlagBits(tcp.FIN, tcp.SYN, tcp.RST, tcp.PSH, tcp.ACK, tcp.URG, tcp.ECE, tcp.CWR)
	if tcp.SYN && !tcp.ACK {
		f.syn = true
	}
	if tcp.SYN && tcp.ACK {
		f.synAck = true
	}

	segLen := uint32(pk.L4Len)
	if tcp.SYN || tcp.FIN {
		segLen++ // SYN and FIN each consume a sequence number
	}
	if segLen > 0 {
		seq, end := tcp.Seq, tcp.Seq+segLen
		switch {
		case !ds.seqKnown || tcp.SYN:
			ds.nextSeq, ds.seqKnown = end, true
		case seq == ds.nextSeq:
			ds.nextSeq = end
		case int32(seq-ds.nextSeq) < 0: // starts before what we expected: retransmission
			ds.retrans++
			if int32(end-ds.nextSeq) > 0 {
				ds.nextSeq = end
			}
		default: // gap: reordering, or loss before the mirror point
			ds.outOfOrder++
			ds.nextSeq = end
		}
	}

	switch {
	case tcp.RST:
		f.rst = true
		t.end(f, "rst")
	case tcp.FIN:
		ds.fin = true
		if f.dir[1-d].fin {
			t.end(f, "fin")
		}
	}
}

// observe records the parse result in the flow. Caller holds mu.
func (t *FlowTable) observe(pk *Packet, res *Result) {
	f := pk.Flow
	if f == nil || res == nil {
		return
	}
	if res.Confidence >= f.appConf || f.app == "" {
		f.app, f.appConf = res.Protocol, max(f.appConf, res.Confidence)
	}
	if f.Protocol != "" {
		f.app = f.Protocol
	}
	for _, tg := range res.Tags {
		f.tag(tg)
	}
	tx := res.Txn
	if tx == nil || tx.Key == "" {
		return
	}
	if tx.Outcome != "" {
		f.tag(tx.Outcome)
	}
	key := res.Protocol + "|" + tx.Key
	if tx.Global {
		if tx.Request {
			if len(t.global) < maxPending {
				t.global[key] = globalTxn{pk.Time, f}
			}
		} else if g, ok := t.global[key]; ok {
			delete(t.global, key)
			g.flow.rtt(pk.Time.Sub(g.at))
		} else {
			f.orphans++
		}
		return
	}
	if tx.Request {
		if f.pending == nil {
			f.pending = map[string]time.Time{}
		}
		if len(f.pending) < maxPending {
			f.pending[key] = pk.Time
		}
	} else if at, ok := f.pending[key]; ok {
		delete(f.pending, key)
		f.rtt(pk.Time.Sub(at))
	} else {
		f.orphans++
	}
}

func (f *Flow) rtt(d time.Duration) {
	if d < 0 {
		d = 0
	}
	f.matched++
	f.rttSum += d
	if f.rttMin == 0 || d < f.rttMin {
		f.rttMin = d
	}
	f.rttMax = max(f.rttMax, d)
}

// advance moves the table clock forward, expiring idle flows and emitting
// periodic updates. Caller holds mu.
func (t *FlowTable) advance(now time.Time) {
	if !now.After(t.now) {
		return
	}
	t.now = now
	for _, l := range []*list.List{t.tcp, t.udp} {
		idle := t.cfg.UDPIdle
		if l == t.tcp {
			idle = t.cfg.TCPIdle
		}
		for e := l.Back(); e != nil; {
			f := e.Value.(*Flow)
			prev := e.Prev()
			switch {
			case f.closed() && now.Sub(f.closedAt) > closeGrace:
				t.remove(f)
			case !f.closed() && now.Sub(f.last) > idle:
				t.end(f, "idle")
				t.remove(f)
			default:
				prev = nil // list is ordered by last seen: nothing older remains
			}
			e = prev
		}
	}
	if now.Sub(t.lastScan) < time.Second {
		return
	}
	t.lastScan = now
	for _, f := range t.flows {
		for k, at := range f.pending {
			if now.Sub(at) > pendingTimeout {
				delete(f.pending, k)
				f.unanswered++
			}
		}
		if !f.closed() && now.Sub(f.lastEmit) >= t.cfg.ActiveTimeout {
			f.lastEmit = now
			t.emit(t.record(f, "update", ""))
		}
	}
	for k, g := range t.global {
		if now.Sub(g.at) > pendingTimeout {
			delete(t.global, k)
			g.flow.unanswered++
		}
	}
}

// end emits the final record; the flow stays in the table (closed) to absorb
// trailing packets until removed.
func (t *FlowTable) end(f *Flow, reason string) {
	if f.closed() {
		return
	}
	f.closedAt = t.now
	if f.last.After(f.closedAt) {
		f.closedAt = f.last
	}
	f.unanswered += uint64(len(f.pending))
	f.pending = nil
	t.emit(t.record(f, "end", reason))
}

func (t *FlowTable) remove(f *Flow) {
	f.idle.Remove(f.elem)
	delete(t.flows, f.key)
}

func (t *FlowTable) evictOldest() {
	var victim *Flow
	for _, l := range []*list.List{t.tcp, t.udp} {
		if e := l.Back(); e != nil {
			if f := e.Value.(*Flow); victim == nil || f.last.Before(victim.last) {
				victim = f
			}
		}
	}
	if victim != nil {
		t.evicted++
		t.end(victim, "evicted")
		t.remove(victim)
	}
}

func (t *FlowTable) record(f *Flow, event, reason string) FlowRecord {
	cli := netip.AddrPortFrom(f.clientIP, f.clientPort)
	srv := f.key.A
	if srv == cli {
		srv = f.key.B
	}
	r := FlowRecord{
		ID: f.id, Event: event, Reason: reason, Session: f.key.Session, VLAN: f.key.VLAN,
		Transport: f.key.Transport.String(), Client: cli.String(), Server: srv.String(), Direction: f.direction,
		First: f.first, Last: f.last,
		ClientPkts: f.dir[0].pkts, ClientBytes: f.dir[0].bytes, ServerPkts: f.dir[1].pkts, ServerBytes: f.dir[1].bytes,
		Handshake:       f.syn && f.synAck,
		Retransmissions: f.dir[0].retrans + f.dir[1].retrans, OutOfOrder: f.dir[0].outOfOrder + f.dir[1].outOfOrder,
		ERSPANLoss: t.loss[f.key.Session] - f.lossAtStart,
		App:        f.app, AppConfidence: f.appConf,
		Matched: f.matched, Unanswered: f.unanswered + uint64(len(f.pending)), Orphans: f.orphans,
		RTTMin: f.rttMin, RTTMax: f.rttMax,
	}
	if f.key.Transport == TransportTCP {
		r.TCPFlags = tcpFlagString(f.flags)
	}
	if f.matched > 0 {
		r.RTTAvg = f.rttSum / time.Duration(f.matched)
	}
	if len(f.tags) > 0 {
		r.Summary = make(map[string]int, len(f.tags))
		for k, v := range f.tags {
			r.Summary[k] = v
		}
	}
	return r
}

// NoteLoss records ERSPAN sequence loss for a session.
func (t *FlowTable) NoteLoss(session uint16, n uint64) {
	t.mu.Lock()
	t.loss[session] += n
	t.mu.Unlock()
}

// Tick advances the clock without a packet (live capture during quiet periods).
func (t *FlowTable) Tick(now time.Time) {
	t.mu.Lock()
	t.advance(now)
	t.mu.Unlock()
}

// Flush ends every flow (session shutdown).
func (t *FlowTable) Flush() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range t.flows {
		t.end(f, "shutdown")
		t.remove(f)
	}
}

// Snapshot returns up to limit flows (0 = all), most recently seen first.
func (t *FlowTable) Snapshot(limit int) []FlowRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	fs := make([]*Flow, 0, len(t.flows))
	for _, f := range t.flows {
		fs = append(fs, f)
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].last.After(fs[j].last) })
	if limit > 0 && len(fs) > limit {
		fs = fs[:limit]
	}
	out := make([]FlowRecord, len(fs))
	for i, f := range fs {
		ev := "update"
		if f.closed() {
			ev = "end"
		}
		out[i] = t.record(f, ev, "")
	}
	return out
}

// Len and Evicted report table size and early evictions.
func (t *FlowTable) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}

func (t *FlowTable) Evicted() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.evicted
}

const flagLetters = "FSRPAUEC"

func tcpFlagBits(bits ...bool) uint8 {
	var v uint8
	for i, b := range bits {
		if b {
			v |= 1 << i
		}
	}
	return v
}

func tcpFlagString(v uint8) string {
	var b []byte
	for i := range flagLetters {
		if v&(1<<i) != 0 {
			b = append(b, flagLetters[i])
		}
	}
	return string(b)
}
