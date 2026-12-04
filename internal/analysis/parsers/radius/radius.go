// Package radius extracts endpoint and NAS identity from RADIUS
// authentication, accounting and dynamic-authorization messages, including
// Cisco device-sensor AV-pairs. Password attributes (User-Password,
// CHAP-Password, Tunnel-Password) and Microsoft vendor attributes (MS-MPPE
// keys) are skipped without being read.
package radius

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"erspan-generator/internal/analysis"
)

type Parser struct{}

func New() *Parser { return &Parser{} }

func (*Parser) Name() string                     { return "radius" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportUDP} }
func (*Parser) DefaultPorts() []uint16           { return []uint16{1812, 1813, 1645, 1646, 3799} }

var codes = map[byte]string{
	1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 4: "Accounting-Request", 5: "Accounting-Response",
	11: "Access-Challenge", 12: "Status-Server", 13: "Status-Client",
	40: "Disconnect-Request", 41: "Disconnect-ACK", 42: "Disconnect-NAK", 43: "CoA-Request", 44: "CoA-ACK", 45: "CoA-NAK",
}

func isRequest(c byte) bool { return c == 1 || c == 4 || c == 12 || c == 13 || c == 40 || c == 43 }

// fromNAS reports whether the sender of code c is the NAS (the network
// device), as opposed to the RADIUS server. CoA/Disconnect requests flow
// from the server to the NAS.
func fromNAS(c byte) bool { return c == 1 || c == 4 || c == 41 || c == 42 || c == 44 || c == 45 }

// attrs walks the attribute list (truncated frames yield the complete
// attributes captured). It returns false if the framing is inconsistent.
func attrs(b []byte, fn func(typ byte, v []byte)) bool {
	if len(b) < 20 {
		return false
	}
	end := int(binary.BigEndian.Uint16(b[2:]))
	if end < 20 || end > 4096 {
		return false
	}
	truncated := end > len(b)
	end = min(end, len(b))
	off := 20
	for off+2 <= end {
		n := int(b[off+1])
		if n < 2 || off+n > end {
			return truncated
		}
		if fn != nil {
			fn(b[off], b[off+2:off+n])
		}
		off += n
	}
	return off == end || truncated
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	b := pk.Payload
	if len(b) < 20 || codes[b[0]] == "" {
		return 0
	}
	if l := int(binary.BigEndian.Uint16(b[2:])); l != len(b) && !(pk.Incomplete() && l > len(b)) {
		return 0
	}
	if attrs(b, nil) {
		return 85
	}
	return 0
}

// Detail is the per-packet RADIUS summary.
type Detail struct {
	Code             string   `json:"code"`
	ID               uint8    `json:"id"`
	CallingStationID string   `json:"calling_station_id,omitempty"`
	CalledStationID  string   `json:"called_station_id,omitempty"`
	SSID             string   `json:"ssid,omitempty"`
	UserName         string   `json:"user_name,omitempty"` // MAC or machine form, or any with --pii
	NASIdentifier    string   `json:"nas_identifier,omitempty"`
	NASIP            string   `json:"nas_ip,omitempty"`
	NASPortType      string   `json:"nas_port_type,omitempty"`
	NASPortID        string   `json:"nas_port_id,omitempty"`
	FramedIP         []string `json:"framed_ip,omitempty"`
	VLAN             string   `json:"vlan,omitempty"`
	EAP              string   `json:"eap,omitempty"` // e.g. "Response/PEAP"
	AcctStatus       string   `json:"acct_status,omitempty"`
	AVPairs          []string `json:"av_pairs,omitempty"` // Cisco AV-pairs other than device-sensor data
}

// flowState remembers each request's endpoint so that responses, which
// carry no Calling-Station-Id, can be attributed.
type flowState struct{ subject map[byte]analysis.AssetRef }

const maxRemembered = 256

func (*Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	b := pk.Payload
	if len(b) < 20 || codes[b[0]] == "" {
		return nil, errors.New("radius: unknown code")
	}
	code := b[0]
	d := &Detail{Code: codes[code], ID: b[1]}
	res := &analysis.Result{Confidence: 90, Detail: d}
	var user, eap []byte
	var sensor []avpair
	ok := attrs(b, func(t byte, v []byte) {
		switch t {
		case 1:
			user = v
		case 4:
			d.NASIP = ip(v)
		case 8, 168:
			if a := ip(v); a != "" && a != "255.255.255.254" && a != "255.255.255.255" { // "assign" / "NAS chooses"
				d.FramedIP = append(d.FramedIP, a)
			}
		case 26:
			for _, p := range ciscoAVPairs(v) {
				if p.sensor() {
					sensor = append(sensor, p)
				} else if !p.secret() {
					d.AVPairs = append(d.AVPairs, analysis.Text(p.key+"="+string(p.val)))
				}
			}
		case 30:
			d.CalledStationID = analysis.Text(string(v))
			if mac, ssid, found := strings.Cut(d.CalledStationID, ":"); found {
				if _, isMAC := normMAC(mac); isMAC {
					d.SSID = ssid
				}
			}
		case 31:
			d.CallingStationID = analysis.Text(string(v))
		case 32:
			d.NASIdentifier = analysis.Text(string(v))
		case 40:
			d.AcctStatus = enum(v, acctStatus)
		case 61:
			d.NASPortType = enum(v, portTypes)
		case 79:
			eap = append(eap, v...)
		case 81:
			if len(v) > 0 && v[0] < 0x20 { // optional tag
				v = v[1:]
			}
			d.VLAN = analysis.Text(string(v))
		case 87:
			d.NASPortID = analysis.Text(string(v))
		case 95:
			if d.NASIP == "" {
				d.NASIP = ip(v)
			}
		}
		// 2 User-Password, 3 CHAP-Password, 69 Tunnel-Password: never read.
	})
	if !ok {
		return nil, errors.New("radius: bad attribute framing")
	}

	// The endpoint: Calling-Station-Id, else a MAC-form User-Name, else what
	// the request in this flow said.
	var client analysis.AssetRef
	if mac, isMAC := normMAC(d.CallingStationID); isMAC {
		client.MAC = mac
	} else if a, err := netip.ParseAddr(d.CallingStationID); err == nil {
		client.IP = a.String() // VPN: the client's public address
	}
	userText := analysis.Text(string(user))
	if mac, isMAC := normMAC(userText); isMAC && client == (analysis.AssetRef{}) {
		client.MAC = mac
	}
	var st *flowState
	if pk.Flow != nil {
		st = pk.Flow.State("radius", func() any { return &flowState{subject: map[byte]analysis.AssetRef{}} }).(*flowState)
		if isRequest(code) && client != (analysis.AssetRef{}) {
			if len(st.subject) >= maxRemembered {
				clear(st.subject)
			}
			st.subject[d.ID] = client
		} else if !isRequest(code) && client == (analysis.AssetRef{}) {
			client = st.subject[d.ID]
		}
	}

	identity(res, client, userText, "radius.user-name", pk.Opts.PII, &d.UserName)
	var eapIdentity string
	d.EAP, eapIdentity = parseEAP(eap)
	if eapIdentity != "" {
		var shown string
		identity(res, client, eapIdentity, "radius.eap-identity", pk.Opts.PII, &shown)
		if d.UserName == "" {
			d.UserName = shown
		}
	}
	for _, a := range d.FramedIP {
		res.Hint(client, "ip", a, "radius.framed-ip", 85)
	}
	res.Hint(client, "vlan", d.VLAN, "radius.tunnel-private-group-id", 70)
	for _, p := range sensor {
		p.hints(res, client)
	}

	nas, server := pk.Sender(), pk.Receiver()
	if !fromNAS(code) {
		nas, server = server, nas
	}
	if code != 12 && code != 13 { // Status-Server may come from a proxy or monitor
		res.Hint(nas, "role", "radius-nas", "radius."+strings.ToLower(d.Code), 80)
		res.Hint(server, "role", "radius-server", "radius."+strings.ToLower(d.Code), 80)
	}
	if fromNAS(code) {
		res.Hint(nas, "device_name", d.NASIdentifier, "radius.nas-identifier", 80)
		res.Hint(nas, "ip", d.NASIP, "radius.nas-ip-address", 80)
	}

	key := fmt.Sprint(d.ID)
	if isRequest(code) {
		res.Txn = &analysis.Txn{Key: key, Request: true}
		res.Tags = append(res.Tags, d.Code)
		if d.AcctStatus != "" {
			res.Tags = append(res.Tags, "acct:"+d.AcctStatus)
		}
	} else {
		res.Txn = &analysis.Txn{Key: key, Outcome: d.Code}
	}
	if d.EAP != "" {
		res.Tags = append(res.Tags, "eap:"+d.EAP)
	}

	res.Info = fmt.Sprintf("%s id=%d", d.Code, d.ID)
	for _, kv := range [][2]string{
		{"station", d.CallingStationID}, {"user", d.UserName}, {"nas", d.NASIdentifier}, {"acct", d.AcctStatus},
		{"eap", d.EAP}, {"ip", strings.Join(d.FramedIP, ",")}, {"vlan", d.VLAN}, {"ssid", d.SSID},
	} {
		if kv[1] != "" {
			res.Info += " " + kv[0] + "=" + kv[1]
		}
	}
	return res, nil
}

// identity classifies a user name: a MAC (MAB) or "host/" machine account
// is device identity; anything else is a person and needs --pii. shown
// receives the value if it may be displayed.
func identity(res *analysis.Result, client analysis.AssetRef, name, src string, pii bool, shown *string) {
	if name == "" {
		return
	}
	if _, isMAC := normMAC(name); isMAC {
		*shown = name
		return
	}
	if h, ok := strings.CutPrefix(strings.ToLower(name), "host/"); ok {
		*shown = name
		res.Hint(client, "hostname", name[len(name)-len(h):], src, 70)
		return
	}
	if pii {
		*shown = name
		res.Hint(client, "user", name, src, 70)
	}
}

// normMAC accepts aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff and
// aabbccddeeff, returning the lower-case colon form.
func normMAC(s string) (string, bool) {
	h := strings.NewReplacer(":", "", "-", "", ".", "").Replace(s)
	if len(h) != 12 {
		return "", false
	}
	mac, err := net.ParseMAC(h[0:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:12])
	if err != nil {
		return "", false
	}
	return mac.String(), true
}

func ip(v []byte) string {
	if a, ok := netip.AddrFromSlice(v); ok && (len(v) == 4 || len(v) == 16) {
		return a.String()
	}
	return ""
}

var (
	acctStatus = map[uint32]string{1: "Start", 2: "Stop", 3: "Interim-Update", 7: "Accounting-On", 8: "Accounting-Off"}
	portTypes  = map[uint32]string{0: "Async", 5: "Virtual", 15: "Ethernet", 16: "xDSL", 17: "Cable", 18: "Wireless-Other", 19: "Wireless-802.11"}
	eapCodes   = map[byte]string{1: "Request", 2: "Response", 3: "Success", 4: "Failure"}
	eapTypes   = map[byte]string{1: "Identity", 2: "Notification", 3: "Nak", 4: "MD5", 6: "GTC", 13: "TLS", 17: "LEAP", 18: "SIM",
		21: "TTLS", 23: "AKA", 25: "PEAP", 26: "MSCHAPv2", 43: "FAST", 50: "AKA'", 52: "PWD", 55: "TEAP", 254: "Expanded"}
)

func enum(v []byte, names map[uint32]string) string {
	if len(v) != 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(v)
	if s, ok := names[n]; ok {
		return s
	}
	return fmt.Sprint(n)
}

// parseEAP summarises the (reassembled) EAP-Message and returns an
// EAP-Response/Identity's identity.
func parseEAP(b []byte) (summary, ident string) {
	if len(b) < 4 {
		return "", ""
	}
	c := eapCodes[b[0]]
	if c == "" {
		c = fmt.Sprint(b[0])
	}
	n := min(int(binary.BigEndian.Uint16(b[2:])), len(b))
	if n < 5 || (b[0] != 1 && b[0] != 2) {
		return c, ""
	}
	t := eapTypes[b[4]]
	if t == "" {
		t = fmt.Sprint(b[4])
	}
	if b[0] == 2 && b[4] == 1 {
		ident = analysis.Text(string(b[5:n]))
	}
	return c + "/" + t, ident
}
