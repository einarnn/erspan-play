// Package assets merges per-frame identity hints into an inventory of
// devices (SPECIFICATION §9.7).
//
// Observations are stored raw, keyed by the (MAC, IP, Sub) they were made
// about, and resolved into assets only when a snapshot is taken. Router
// detection, IP↔MAC merging, the Modbus sub-device fold and the DICOM
// forwarder rule are therefore views over the observations: a MAC that turns
// out to be a router after its ninth address has not already absorbed the
// hints of the devices behind it.
package assets

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/macfilter"
	"erspan-generator/internal/refdata"
)

const (
	defaultMaxRecords = 100000 // observation keys; further ones are dropped and counted
	maxValues         = 64     // distinct values kept per field per observation key
)

// Config tunes the inventory.
type Config struct {
	RouterIPThreshold int // a MAC with more distinct addresses than this is a router
	MaxRecords        int // 0 = default
}

type key struct{ mac, ip, sub string }

type stat struct {
	conf        int
	count       uint64
	first, last time.Time
}

func (s *stat) merge(o *stat) {
	s.conf = max(s.conf, o.conf)
	s.count += o.count
	if s.first.IsZero() || o.first.Before(s.first) {
		s.first = o.first
	}
	if o.last.After(s.last) {
		s.last = o.last
	}
}

// record holds everything observed about one key.
type record struct {
	first, last time.Time
	protocols   map[string]bool
	vlans       map[uint16]bool
	sessions    map[uint16]bool
	fields      map[string]map[string]map[string]*stat // field → value → source
}

type binding struct {
	mac  string
	l2   bool // from link-layer evidence (ARP, LLDP, CDP): valid even for a router's MAC
	last time.Time
}

// Inventory is safe for concurrent use: the receiver calls Observe while
// UIs take snapshots.
type Inventory struct {
	cfg Config
	db  *refdata.DB

	mu       sync.Mutex
	recs     map[key]*record
	macNets  map[string]map[string]bool // MAC → distinct IPv4 addresses / IPv6 /64s
	bindings map[string]binding         // IP → MAC
	excl     *macfilter.List
	dropped  uint64
}

func New(db *refdata.DB, cfg Config) *Inventory {
	if cfg.MaxRecords == 0 {
		cfg.MaxRecords = defaultMaxRecords
	}
	return &Inventory{cfg: cfg, db: db, recs: map[key]*record{}, macNets: map[string]map[string]bool{},
		bindings: map[string]binding{}}
}

// Dropped counts observations discarded because the inventory was full.
func (inv *Inventory) Dropped() uint64 {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	return inv.dropped
}

// normMAC returns the canonical form of a unicast MAC, or "".
func normMAC(s string) string {
	m, err := net.ParseMAC(s)
	if err != nil || len(m) != 6 || refdata.Multicast(m) || string(m) == "\x00\x00\x00\x00\x00\x00" {
		return ""
	}
	return m.String()
}

// normIP returns the canonical form of a unicast IP, or "".
func normIP(a netip.Addr) string {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return ""
	}
	return a.String()
}

func parseIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return normIP(a)
}

// SetExclusions replaces the MAC exclusion list and purges what is stored
// about the MACs it matches. Their observations are dropped from then on:
// removing an entry later does not bring them back.
func (inv *Inventory) SetExclusions(l *macfilter.List) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	inv.excl = l
	for k := range inv.recs {
		if inv.excluded(k) {
			delete(inv.recs, k)
		}
	}
	for ip, b := range inv.bindings {
		if l.Match(b.mac) {
			delete(inv.bindings, ip)
		}
	}
}

// excluded reports whether observations under k are dropped: those about an
// excluded MAC, except a router's (MAC, IP) observations, which describe the
// devices behind it. A MAC classed as a router only after its ninth address
// has had its earlier (MAC, IP) observations dropped already.
func (inv *Inventory) excluded(k key) bool {
	return k.mac != "" && inv.excl.Match(k.mac) && (k.ip == "" || len(inv.macNets[k.mac]) <= inv.cfg.RouterIPThreshold)
}

func (inv *Inventory) record(k key, t time.Time) *record {
	if inv.excluded(k) {
		return nil
	}
	r := inv.recs[k]
	if r == nil {
		if len(inv.recs) >= inv.cfg.MaxRecords {
			inv.dropped++
			return nil
		}
		r = &record{first: t}
		inv.recs[k] = r
	}
	if t.After(r.last) {
		r.last = t
	}
	if t.Before(r.first) {
		r.first = t
	}
	return r
}

func (r *record) add(field, value, source string, conf int, t time.Time) {
	if r.fields == nil {
		r.fields = map[string]map[string]map[string]*stat{}
	}
	vals := r.fields[field]
	if vals == nil {
		vals = map[string]map[string]*stat{}
		r.fields[field] = vals
	}
	srcs := vals[value]
	if srcs == nil {
		if len(vals) >= maxValues {
			return
		}
		srcs = map[string]*stat{}
		vals[value] = srcs
	}
	s := srcs[source]
	if s == nil {
		s = &stat{first: t}
		srcs[source] = s
	}
	s.merge(&stat{conf: conf, count: 1, first: t, last: t})
}

// countNet records that ip was seen with mac, for router detection. IPv6
// counts per /64 so that rotating privacy addresses do not make a host look
// like a router; link-local addresses are always on-link and not counted.
func (inv *Inventory) countNet(mac string, ip netip.Addr) {
	ip = ip.Unmap()
	if mac == "" || normIP(ip) == "" || ip.IsLinkLocalUnicast() {
		return
	}
	n := ip.String()
	if ip.Is6() {
		n = netip.PrefixFrom(ip, 64).Masked().String()
	}
	s := inv.macNets[mac]
	if s == nil {
		if len(inv.macNets) >= inv.cfg.MaxRecords {
			return
		}
		s = map[string]bool{}
		inv.macNets[mac] = s
	}
	if len(s) <= inv.cfg.RouterIPThreshold { // enough to decide
		s[n] = true
	}
}

func (inv *Inventory) bind(mac, ip string, l2 bool, t time.Time) {
	if mac == "" || ip == "" || inv.excl.Match(mac) {
		return
	}
	if _, ok := inv.bindings[ip]; !ok && len(inv.bindings) >= inv.cfg.MaxRecords {
		return
	}
	inv.bindings[ip] = binding{mac: mac, l2: l2, last: t}
}

// Observe records one analysed frame: a sighting of its sender, the OUI
// vendor (or randomisation) of the sender's MAC, ARP bindings, and the
// parser's hints.
func (inv *Inventory) Observe(pk *analysis.Packet, res *analysis.Result) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	t := pk.Time
	src, dst := normMAC(pk.SrcMAC.String()), normMAC(pk.DstMAC.String())
	inv.countNet(src, pk.SrcIP)
	inv.countNet(dst, pk.DstIP)
	if src != "" {
		// The OUI describes the MAC itself, not addresses routed through it.
		macRec := inv.record(key{mac: src}, t)
		if r := macRec; r != nil {
			if refdata.LocallyAdministered(pk.SrcMAC) {
				r.add("mac_randomized", "true", "oui", 100, t)
			} else if v := inv.db.Vendor(pk.SrcMAC); v != "" {
				r.add("vendor", v, "oui", 30, t)
			}
		}
		sight := macRec
		if ip := normIP(pk.SrcIP); ip != "" {
			sight = inv.record(key{mac: src, ip: ip}, t)
		}
		if r := sight; r != nil {
			if r.vlans == nil {
				r.vlans, r.sessions, r.protocols = map[uint16]bool{}, map[uint16]bool{}, map[string]bool{}
			}
			if pk.VLAN != 0 {
				r.vlans[pk.VLAN] = true
			}
			r.sessions[pk.Session] = true
			if res != nil {
				r.protocols[res.Protocol] = true
			}
		}
	}
	if pk.Pkt != nil {
		if arp, ok := pk.Pkt.Layer(layers.LayerTypeARP).(*layers.ARP); ok {
			a, _ := netip.AddrFromSlice(arp.SourceProtAddress)
			inv.bind(normMAC(net.HardwareAddr(arp.SourceHwAddress).String()), normIP(a), true, t)
		}
	}
	if res == nil {
		return
	}
	for _, h := range res.Hints {
		k := key{mac: normMAC(h.Subject.MAC), ip: parseIP(h.Subject.IP), sub: h.Subject.Sub}
		if k.mac == "" && k.ip == "" {
			continue
		}
		if r := inv.record(k, t); r != nil {
			r.add(h.Field, h.Value, h.Source, h.Confidence, t)
		}
		if h.Field == "ip" && k.sub == "" {
			inv.bind(k.mac, parseIP(h.Value), strings.HasPrefix(h.Source, "lldp.") || strings.HasPrefix(h.Source, "cdp."), t)
		}
	}
}
