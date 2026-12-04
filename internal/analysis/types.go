// Package analysis decodes application protocols in decapsulated frames, one
// frame at a time, and turns them into per-packet results, flow state and
// asset-identity hints. See SPECIFICATION §9.
package analysis

import (
	"net"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Transport says which layer a parser's payload comes from.
type Transport uint8

const (
	TransportL2 Transport = iota + 1
	TransportUDP
	TransportTCP
)

func (t Transport) String() string {
	switch t {
	case TransportL2:
		return "l2"
	case TransportUDP:
		return "udp"
	case TransportTCP:
		return "tcp"
	}
	return "?"
}

// Options gate sensitive or bulky decoding.
type Options struct {
	PII    bool // patient identifiers, RADIUS user names, EAP identities
	Values bool // bulk process values (registers, present-value)
}

// AssetRef identifies the device a hint describes. MAC is lower-case,
// colon-separated; either field may be empty. Sub names a device reached
// through the MAC/IP (a BACnet router or Modbus gateway), e.g.
// "bacnet:5:0a" for network 5, MS/TP address 0x0a.
type AssetRef struct {
	MAC string `json:"mac,omitempty"`
	IP  string `json:"ip,omitempty"`
	Sub string `json:"sub,omitempty"`
}

// Hint is one observed identity attribute of a device.
type Hint struct {
	Subject    AssetRef `json:"subject"`
	Field      string   `json:"field"`
	Value      string   `json:"value"`
	Source     string   `json:"source"`
	Confidence int      `json:"confidence"`
}

// Txn marks a result as one half of a request/response exchange.
type Txn struct {
	Key     string // protocol-specific identifier (e.g. DNS ID, Modbus transaction ID)
	Request bool
	Global  bool   // match across flows (e.g. DHCP xid) rather than within the flow
	Outcome string // for responses: e.g. "NOERROR", "Access-Accept", "exception 2"
}

// Result is a successful decode of one frame's payload.
type Result struct {
	Protocol   string   `json:"protocol"`
	Confidence int      `json:"confidence"`
	Info       string   `json:"info"`
	Partial    bool     `json:"partial,omitempty"` // message continues beyond this frame or frame truncated
	Detail     any      `json:"detail,omitempty"`  // protocol-specific, JSON-tagged
	Hints      []Hint   `json:"hints,omitempty"`
	Tags       []string `json:"-"` // counted in the flow summary (e.g. "C-ECHO-RQ", "fc=3")
	Txn        *Txn     `json:"-"`
}

// Hint appends a hint with the given subject. The value is passed through
// Text; empty values and subjects are ignored.
func (r *Result) Hint(subject AssetRef, field, value, source string, confidence int) {
	value = Text(value)
	if value == "" || subject == (AssetRef{}) {
		return
	}
	r.Hints = append(r.Hints, Hint{Subject: subject, Field: field, Value: value, Source: source, Confidence: confidence})
}

// Packet is the per-frame context handed to parsers.
type Packet struct {
	Time      time.Time
	Session   uint16
	VLAN      uint16
	Truncated bool // ERSPAN T bit: the frame was cut short

	SrcMAC, DstMAC net.HardwareAddr
	EtherType      layers.EthernetType // after VLAN tags; 0 for 802.3 length frames
	LLC            *layers.LLC         // 802.2 LLC, if present
	SNAP           *layers.SNAP        // SNAP, if present
	L2Payload      []byte              // bytes after Ethernet/VLAN/LLC/SNAP headers

	SrcIP, DstIP     netip.Addr
	Transport        Transport // 0 if no L4 payload of interest
	SrcPort, DstPort uint16
	TCP              *layers.TCP
	Payload          []byte // L4 payload as captured (may be cut short)
	IPLen            int    // IP packet length per its header (accurate even if truncated)
	L4Len            int    // L4 payload length per the IP/L4 headers (>= len(Payload) unless lying)

	Pkt  gopacket.Packet // the decoded inner frame
	Flow *Flow           // nil for L2 frames
	Opts Options
}

func (p *Packet) wireLen() int {
	if p.IPLen > 0 {
		return p.IPLen
	}
	return len(p.L2Payload)
}

// Incomplete reports whether the L4 payload was cut short (ERSPAN
// truncation, snaplen, or an inner IP fragment).
func (p *Packet) Incomplete() bool { return p.Truncated || len(p.Payload) < p.L4Len }

// Sender is the AssetRef of the frame's source.
func (p *Packet) Sender() AssetRef {
	r := AssetRef{MAC: p.SrcMAC.String()}
	if p.SrcIP.IsValid() {
		r.IP = p.SrcIP.String()
	}
	return r
}

// Receiver is the AssetRef of the frame's destination.
func (p *Packet) Receiver() AssetRef {
	r := AssetRef{MAC: p.DstMAC.String()}
	if p.DstIP.IsValid() {
		r.IP = p.DstIP.String()
	}
	return r
}

// FromClient reports whether the frame was sent by the flow's client.
func (p *Packet) FromClient() bool {
	return p.Flow == nil || p.Flow.isClient(p.SrcIP, p.SrcPort)
}

// Parser is a passive decoder for one protocol.
type Parser interface {
	Name() string
	Transports() []Transport
	DefaultPorts() []uint16 // UDP/TCP ports; ignored for L2
	// Sniff returns 0-100: how strongly the payload looks like this protocol.
	// It must be cheap and must not allocate much.
	Sniff(p *Packet) int
	// Parse decodes the payload. Errors (or results below the acceptance
	// threshold) make the registry try the next candidate.
	Parse(p *Packet) (*Result, error)
}
