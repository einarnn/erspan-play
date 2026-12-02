package receiver

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gopacket/gopacket/layers"
)

const (
	reasmTimeout    = 30 * time.Second // RFC 8200 §4.5: 60s max; 30s keeps memory down
	reasmMaxPending = 1024             // concurrent datagrams being reassembled
	reasmMaxSize    = 65535
)

type key6 struct {
	src, dst netip.Addr
	id       uint32
}

type frag6 struct {
	off  int
	data []byte
}

type pending6 struct {
	first time.Time
	frags []frag6
	total int // -1 until the last fragment arrives
	next  layers.IPProtocol
}

// reasm6 reassembles IPv6 fragments. Not safe for concurrent use.
type reasm6 struct {
	m       map[key6]*pending6
	dropped uint64 // datagrams abandoned (timeout, overflow, oversize)
}

func newReasm6() *reasm6 { return &reasm6{m: map[key6]*pending6{}} }

// add stores a fragment. When the datagram is complete it returns the
// reassembled payload (the data following the fragment header) and its
// upper-layer protocol.
func (r *reasm6) add(ip *layers.IPv6, f *layers.IPv6Fragment, ts time.Time) ([]byte, layers.IPProtocol, bool) {
	src, _ := netip.AddrFromSlice(ip.SrcIP)
	dst, _ := netip.AddrFromSlice(ip.DstIP)
	k := key6{src, dst, f.Identification}
	off := int(f.FragmentOffset) * 8
	data := f.Payload

	p := r.m[k]
	if p == nil {
		if len(r.m) >= reasmMaxPending {
			r.dropped++
			return nil, 0, false
		}
		p = &pending6{first: ts, total: -1}
		r.m[k] = p
	}
	if off+len(data) > reasmMaxSize {
		delete(r.m, k)
		r.dropped++
		return nil, 0, false
	}
	if off == 0 {
		p.next = f.NextHeader
	}
	if !f.MoreFragments {
		p.total = off + len(data)
	}
	p.frags = append(p.frags, frag6{off, data})
	if p.total < 0 {
		return nil, 0, false
	}

	slices.SortFunc(p.frags, func(a, b frag6) int { return a.off - b.off })
	covered := 0
	for _, fr := range p.frags {
		if fr.off > covered {
			return nil, 0, false // hole
		}
		covered = max(covered, fr.off+len(fr.data))
	}
	if covered < p.total {
		return nil, 0, false
	}
	if covered > p.total { // data beyond the final fragment: inconsistent, drop
		delete(r.m, k)
		r.dropped++
		return nil, 0, false
	}
	out := make([]byte, p.total)
	for _, fr := range p.frags {
		copy(out[fr.off:], fr.data)
	}
	delete(r.m, k)
	return out, p.next, true
}

// expire drops incomplete datagrams older than the timeout.
func (r *reasm6) expire(now time.Time) {
	for k, p := range r.m {
		if now.Sub(p.first) > reasmTimeout {
			delete(r.m, k)
			r.dropped++
		}
	}
}
