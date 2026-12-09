package assets

import (
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
)

// Value is one observed value of a field.
type Value struct {
	Value      string    `json:"value"`
	Sources    []string  `json:"sources"`
	Confidence int       `json:"confidence"` // highest seen
	Count      uint64    `json:"count"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// Asset is a resolved device. Exactly one of MAC and IP is the identity:
// IP-keyed assets are devices seen only through a router (or by IP alone).
type Asset struct {
	Key       string             `json:"key"`
	MAC       string             `json:"mac,omitempty"`
	IP        string             `json:"ip,omitempty"`
	Sub       string             `json:"sub,omitempty"`    // device behind a gateway
	Parent    string             `json:"parent,omitempty"` // key of the gateway, for Sub assets
	Router    bool               `json:"router,omitempty"`
	Behind    string             `json:"behind,omitempty"` // router MAC an IP-keyed asset was seen through
	IPs       []string           `json:"ips,omitempty"`
	Protocols []string           `json:"protocols,omitempty"`
	Roles     []string           `json:"roles,omitempty"`
	VLANs     []uint16           `json:"vlans,omitempty"`
	Sessions  []uint16           `json:"sessions,omitempty"`
	FirstSeen time.Time          `json:"first_seen"`
	LastSeen  time.Time          `json:"last_seen"`
	Fields    map[string][]Value `json:"fields,omitempty"` // values best first
}

// Best returns the best value of field: highest confidence, then most
// recent.
func (a *Asset) Best(field string) string {
	if v := a.Fields[field]; len(v) > 0 {
		return v[0].Value
	}
	return ""
}

type assetKey struct{ mac, ip, sub string }

func (k assetKey) String() string {
	s := k.mac
	if s == "" {
		s = "ip:" + k.ip
	}
	if k.sub != "" {
		s += "/" + k.sub
	}
	return s
}

func (k assetKey) parent() assetKey { return assetKey{mac: k.mac, ip: k.ip} }

// building is an asset being assembled from records.
type building struct {
	k           assetKey
	behind      string
	first, last time.Time
	ips         map[string]bool
	protocols   map[string]bool
	vlans       map[uint16]bool
	sessions    map[uint16]bool
	fields      map[string]map[string]map[string]*stat
}

func newBuilding(k assetKey) *building {
	return &building{k: k, ips: map[string]bool{}, protocols: map[string]bool{}, vlans: map[uint16]bool{},
		sessions: map[uint16]bool{}, fields: map[string]map[string]map[string]*stat{}}
}

func (b *building) absorbTimes(first, last time.Time) {
	if b.first.IsZero() || first.Before(b.first) {
		b.first = first
	}
	if last.After(b.last) {
		b.last = last
	}
}

func (b *building) addFields(f map[string]map[string]map[string]*stat) {
	for field, vals := range f {
		if b.fields[field] == nil {
			b.fields[field] = map[string]map[string]*stat{}
		}
		for v, srcs := range vals {
			if b.fields[field][v] == nil {
				b.fields[field][v] = map[string]*stat{}
			}
			for src, s := range srcs {
				d := b.fields[field][v][src]
				if d == nil {
					d = &stat{}
					b.fields[field][v][src] = d
				}
				d.merge(s)
			}
		}
	}
}

func (b *building) absorb(o *building) {
	b.absorbTimes(o.first, o.last)
	maps.Copy(b.ips, o.ips)
	maps.Copy(b.protocols, o.protocols)
	maps.Copy(b.vlans, o.vlans)
	maps.Copy(b.sessions, o.sessions)
	b.addFields(o.fields)
}

func (b *building) hasRole(role string) bool { return b.fields["role"][role] != nil }

// Snapshot resolves the observations into assets, sorted by key.
func (inv *Inventory) Snapshot() []Asset {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	routers := map[string]bool{}
	for mac, nets := range inv.macNets {
		if len(nets) > inv.cfg.RouterIPThreshold {
			routers[mac] = true
		}
	}
	// Direct L2 adjacency: an IP sent from a non-router MAC belongs to it.
	adjacent := map[string]string{}
	adjAt := map[string]time.Time{}
	for k, r := range inv.recs {
		if k.mac != "" && k.ip != "" && k.sub == "" && !routers[k.mac] && r.last.After(adjAt[k.ip]) {
			adjacent[k.ip], adjAt[k.ip] = k.mac, r.last
		}
	}
	owner := func(ip string) string {
		if b, ok := inv.bindings[ip]; ok && (b.l2 || !routers[b.mac]) {
			return b.mac
		}
		return adjacent[ip]
	}
	resolve := func(k key) (assetKey, string) {
		switch {
		case k.mac != "" && !routers[k.mac], k.mac != "" && k.ip == "":
			return assetKey{mac: k.mac, sub: k.sub}, ""
		case owner(k.ip) != "":
			return assetKey{mac: owner(k.ip), sub: k.sub}, ""
		}
		return assetKey{ip: k.ip, sub: k.sub}, k.mac
	}

	out := map[assetKey]*building{}
	get := func(k assetKey) *building {
		b := out[k]
		if b == nil {
			b = newBuilding(k)
			out[k] = b
		}
		return b
	}
	for k, r := range inv.recs {
		ak, behind := resolve(k)
		b := get(ak)
		if behind != "" {
			b.behind = behind
		}
		b.absorbTimes(r.first, r.last)
		if k.ip != "" && k.sub == "" {
			b.ips[k.ip] = true
		}
		maps.Copy(b.protocols, r.protocols)
		maps.Copy(b.vlans, r.vlans)
		maps.Copy(b.sessions, r.sessions)
		b.addFields(r.fields)
		if k.sub == "" {
			for ip := range r.fields["ip"] {
				if ip = parseIP(ip); ip != "" {
					b.ips[ip] = true
				}
			}
		}
	}

	// A lone Modbus sub-device is the parent itself unless the parent has
	// shown itself to be a gateway (SPECIFICATION §9.7).
	modbusSubs := map[assetKey][]assetKey{}
	for k := range out {
		if strings.HasPrefix(k.sub, "modbus:") {
			modbusSubs[k.parent()] = append(modbusSubs[k.parent()], k)
		}
	}
	for p, subs := range modbusSubs {
		if len(subs) == 1 && (out[p] == nil || !out[p].hasRole("modbus-gateway")) {
			get(p).absorb(out[subs[0]])
			delete(out, subs[0])
		}
	}
	// A DICOM forwarder's dataset hints describe the modalities it relays.
	for _, b := range out {
		if !b.hasRole("dicom-forwarder") {
			continue
		}
		for field, vals := range b.fields {
			for v, srcs := range vals {
				for src := range srcs {
					if strings.HasPrefix(src, "dicom.dataset.") {
						delete(srcs, src)
					}
				}
				if len(srcs) == 0 {
					delete(vals, v)
				}
			}
			if len(vals) == 0 {
				delete(b.fields, field)
			}
		}
	}

	assets := make([]Asset, 0, len(out))
	for k, b := range out {
		a := Asset{Key: k.String(), MAC: k.mac, IP: k.ip, Sub: k.sub, Router: k.sub == "" && routers[k.mac],
			Behind: b.behind, FirstSeen: b.first, LastSeen: b.last,
			IPs: sortedKeys(b.ips), Protocols: sortedKeys(b.protocols), VLANs: sortedKeys(b.vlans), Sessions: sortedKeys(b.sessions)}
		if k.sub != "" {
			a.Parent = k.parent().String()
		}
		if len(b.fields) > 0 {
			a.Fields = map[string][]Value{}
		}
		for field, vals := range b.fields {
			for v, srcs := range vals {
				val := Value{Value: v}
				var s stat
				for src, st := range srcs {
					val.Sources = append(val.Sources, src)
					s.merge(st)
				}
				sort.Strings(val.Sources)
				val.Confidence, val.Count, val.FirstSeen, val.LastSeen = s.conf, s.count, s.first, s.last
				a.Fields[field] = append(a.Fields[field], val)
			}
			sort.Slice(a.Fields[field], func(i, j int) bool {
				x, y := a.Fields[field][i], a.Fields[field][j]
				if x.Confidence != y.Confidence {
					return x.Confidence > y.Confidence
				}
				if !x.LastSeen.Equal(y.LastSeen) {
					return x.LastSeen.After(y.LastSeen)
				}
				return x.Value < y.Value
			})
		}
		for _, v := range a.Fields["role"] {
			a.Roles = append(a.Roles, v.Value)
		}
		sort.Strings(a.Roles)
		assets = append(assets, a)
	}
	sort.Slice(assets, func(i, j int) bool { return assets[i].Key < assets[j].Key })
	return assets
}

func sortedKeys[K interface{ ~string | ~uint16 }](m map[K]bool) []K {
	if len(m) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(m))
}
