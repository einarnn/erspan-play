package analysis

import (
	"fmt"
	"slices"
	"sort"
	"sync"
)

const (
	acceptConfidence = 50 // minimum result confidence to accept a parse
	stickyConfidence = 80 // result confidence that pins a flow to a protocol
	sniffThreshold   = 50 // minimum sniff score to try a parser on a non-configured port
	maxStickyFails   = 5  // consecutive failures before re-detecting a flow's protocol
)

// ParserStats counts registry activity per parser.
type ParserStats struct {
	Attempts  uint64 `json:"attempts"`
	Successes uint64 `json:"successes"`
	Failures  uint64 `json:"failures"`
}

// Registry selects and runs parsers for each frame.
type Registry struct {
	parsers []Parser
	byName  map[string]Parser
	ports   map[Transport]map[uint16][]Parser
	sniff   bool

	mu    sync.Mutex
	stats map[string]*ParserStats
}

// NewRegistry builds a registry. ports overrides a parser's default ports by
// protocol name (an empty list disables port matching for that parser).
func NewRegistry(parsers []Parser, ports map[string][]uint16, sniff bool) (*Registry, error) {
	r := &Registry{
		parsers: parsers, byName: map[string]Parser{}, sniff: sniff,
		ports: map[Transport]map[uint16][]Parser{}, stats: map[string]*ParserStats{},
	}
	for _, p := range parsers {
		if _, dup := r.byName[p.Name()]; dup {
			return nil, fmt.Errorf("analysis: duplicate parser %q", p.Name())
		}
		r.byName[p.Name()] = p
		r.stats[p.Name()] = &ParserStats{}
	}
	for name := range ports {
		if _, ok := r.byName[name]; !ok {
			return nil, fmt.Errorf("analysis: unknown protocol %q in ports (known: %v)", name, r.Names())
		}
	}
	for _, p := range parsers {
		pp, override := ports[p.Name()]
		if !override {
			pp = p.DefaultPorts()
		}
		for _, t := range p.Transports() {
			if t == TransportL2 {
				continue
			}
			if r.ports[t] == nil {
				r.ports[t] = map[uint16][]Parser{}
			}
			for _, port := range pp {
				r.ports[t][port] = append(r.ports[t][port], p)
			}
		}
	}
	return r, nil
}

// Names lists registered protocol names, sorted.
func (r *Registry) Names() []string {
	var n []string
	for name := range r.byName {
		n = append(n, name)
	}
	sort.Strings(n)
	return n
}

// Stats returns a copy of the per-parser counters.
func (r *Registry) Stats() map[string]ParserStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]ParserStats, len(r.stats))
	for k, v := range r.stats {
		out[k] = *v
	}
	return out
}

func handles(p Parser, t Transport) bool { return slices.Contains(p.Transports(), t) }

// candidates orders parsers for a frame: sticky flow protocol, then port
// matches (server port first when known), then sniffed parsers by score.
func (r *Registry) candidates(pk *Packet) []Parser {
	var out []Parser
	add := func(p Parser) {
		if p != nil && handles(p, pk.Transport) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if pk.Flow != nil && pk.Flow.Protocol != "" {
		add(r.byName[pk.Flow.Protocol])
	}
	if pk.Transport != TransportL2 {
		first, second := pk.DstPort, pk.SrcPort
		if pk.Flow != nil && !pk.FromClient() {
			first, second = second, first // the server's port is the informative one
		}
		for _, port := range []uint16{first, second} {
			for _, p := range r.ports[pk.Transport][port] {
				add(p)
			}
		}
	}
	if r.sniff || pk.Transport == TransportL2 { // L2 signatures (EtherType, SAP) are definitive
		type scored struct {
			p     Parser
			score int
		}
		var s []scored
		for _, p := range r.parsers {
			if handles(p, pk.Transport) && !slices.Contains(out, p) {
				if sc := p.Sniff(pk); sc >= sniffThreshold {
					s = append(s, scored{p, sc})
				}
			}
		}
		sort.SliceStable(s, func(i, j int) bool { return s[i].score > s[j].score })
		for _, c := range s {
			out = append(out, c.p)
		}
	}
	return out
}

// Analyze tries candidate parsers in order and returns the first accepted
// result, or nil. Parser panics are contained and counted as failures:
// captured traffic is hostile input.
func (r *Registry) Analyze(pk *Packet) *Result {
	if pk.Transport == 0 || (pk.Transport != TransportL2 && len(pk.Payload) == 0) {
		return nil
	}
	sticky := ""
	if pk.Flow != nil {
		sticky = pk.Flow.Protocol
	}
	for _, p := range r.candidates(pk) {
		res := r.try(p, pk)
		if res == nil {
			if p.Name() == sticky {
				pk.Flow.stickyFails++
				if pk.Flow.stickyFails >= maxStickyFails {
					pk.Flow.Protocol, pk.Flow.stickyFails, sticky = "", 0, ""
				}
			}
			continue
		}
		if pk.Flow != nil {
			switch {
			case p.Name() == sticky:
				pk.Flow.stickyFails = 0
			case sticky == "" && res.Confidence >= stickyConfidence:
				// Only an undetected flow becomes sticky: a one-off match by
				// another parser must not relabel an established flow.
				pk.Flow.Protocol, pk.Flow.stickyFails = p.Name(), 0
			}
		}
		return res
	}
	return nil
}

func (r *Registry) try(p Parser, pk *Packet) (res *Result) {
	st := r.stats[p.Name()]
	defer func() {
		if recover() != nil {
			res = nil
		}
		r.mu.Lock()
		st.Attempts++
		if res != nil {
			st.Successes++
		} else {
			st.Failures++
		}
		r.mu.Unlock()
	}()
	out, err := p.Parse(pk)
	if err != nil || out == nil || out.Confidence < acceptConfidence {
		return nil
	}
	if out.Protocol == "" {
		out.Protocol = p.Name()
	}
	if pk.Incomplete() {
		out.Partial = true
	}
	return out
}
