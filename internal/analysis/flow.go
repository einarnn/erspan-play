package analysis

import "net/netip"

// Flow is per-conversation state shared with parsers. The flow table that
// creates and ages flows is added in plan step 12.
type Flow struct {
	Protocol    string // sticky application protocol ("" = undetected)
	stickyFails int

	clientIP   netip.Addr
	clientPort uint16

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
