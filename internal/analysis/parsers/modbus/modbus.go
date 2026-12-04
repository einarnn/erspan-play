// Package modbus decodes Modbus/TCP (MBAP) per segment. Identity comes from
// Read Device Identification (function 43, MEI 14) and Report Server ID
// (17). Register and coil values are only kept with --values.
//
// Unit IDs 1-247 are reported as AssetRef.Sub "modbus:N": they may be serial
// devices behind a TCP gateway. Units 0 and 255 address the TCP device
// itself. A native device that answers on unit 1 therefore appears as a
// single sub-device; the asset inventory folds a lone sub-device back into
// its parent (SPECIFICATION §9.7).
package modbus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"erspan-generator/internal/analysis"
)

type Parser struct{}

func New() *Parser { return &Parser{} }

func (*Parser) Name() string                     { return "modbus" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportTCP} }
func (*Parser) DefaultPorts() []uint16           { return []uint16{502} }

const (
	port       = 502
	maxLength  = 254 // MBAP length: unit ID + PDU (max ADU 260)
	maxValues  = 32  // values kept per packet with --values
	maxPending = 256 // requests remembered per flow for response addressing
)

var functions = map[byte]string{
	1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers", 4: "Read Input Registers",
	5: "Write Single Coil", 6: "Write Single Register", 7: "Read Exception Status", 8: "Diagnostics",
	11: "Get Comm Event Counter", 12: "Get Comm Event Log", 15: "Write Multiple Coils", 16: "Write Multiple Registers",
	17: "Report Server ID", 20: "Read File Record", 21: "Write File Record", 22: "Mask Write Register",
	23: "Read/Write Multiple Registers", 24: "Read FIFO Queue", 43: "Encapsulated Interface Transport",
}

var exceptions = map[byte]string{
	1: "Illegal Function", 2: "Illegal Data Address", 3: "Illegal Data Value", 4: "Server Device Failure",
	5: "Acknowledge", 6: "Server Device Busy", 8: "Memory Parity Error",
	10: "Gateway Path Unavailable", 11: "Gateway Target Device Failed to Respond",
}

// header validates the first MBAP header and returns the ADU length.
func header(pk *analysis.Packet) (int, bool) {
	b := pk.Payload
	if len(b) < 8 || b[2] != 0 || b[3] != 0 {
		return 0, false
	}
	l := int(binary.BigEndian.Uint16(b[4:]))
	if l < 2 || l > maxLength {
		return 0, false
	}
	switch n := 6 + l; {
	case n == len(b), n > len(b) && pk.Incomplete():
	case n < len(b): // pipelined: the next ADU must look like one too
		if r := b[n:]; len(r) < 8 || r[2] != 0 || r[3] != 0 {
			return 0, false
		}
	default:
		return 0, false
	}
	if functions[b[7]&0x7f] == "" {
		return 0, false
	}
	return 6 + l, true
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	if _, ok := header(pk); ok {
		return 80
	}
	return 0
}

// Detail is the per-packet Modbus summary (first ADU in the segment).
type Detail struct {
	TransactionID uint16            `json:"transaction_id"`
	Unit          uint8             `json:"unit"`
	FC            uint8             `json:"fc"`
	Function      string            `json:"function"`
	Response      bool              `json:"response"`
	Exception     string            `json:"exception,omitempty"`
	Address       *uint16           `json:"address,omitempty"`
	Quantity      uint16            `json:"quantity,omitempty"`
	DeviceID      map[string]string `json:"device_id,omitempty"` // 43/14 objects
	ServerID      string            `json:"server_id,omitempty"` // 17: printable portion
	Values        []string          `json:"values,omitempty"`    // only with --values
	MoreADUs      int               `json:"more_adus,omitempty"` // further ADUs in the segment (not decoded)
}

type request struct {
	fc   byte
	addr uint16
}

type flowState struct{ pending map[uint32]request }

func isRequest(pk *analysis.Packet) bool {
	switch {
	case pk.DstPort == port && pk.SrcPort != port:
		return true
	case pk.SrcPort == port && pk.DstPort != port:
		return false
	}
	return pk.FromClient()
}

func (*Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	n, ok := header(pk)
	if !ok {
		return nil, errors.New("modbus: not an MBAP header")
	}
	b := pk.Payload
	d := &Detail{TransactionID: binary.BigEndian.Uint16(b), Unit: b[6], FC: b[7] & 0x7f, Response: !isRequest(pk)}
	d.Function = functions[d.FC]
	d.MoreADUs = countADUs(b[min(n, len(b)):])
	pdu := b[8:min(n, len(b))]
	conf := 75
	if pk.SrcPort == port || pk.DstPort == port {
		conf = 90
	}
	res := &analysis.Result{Confidence: conf, Detail: d}

	server, client := pk.Receiver(), pk.Sender()
	if d.Response {
		server, client = client, server
	}
	device := server
	if d.Unit >= 1 && d.Unit <= 247 {
		device.Sub = fmt.Sprintf("modbus:%d", d.Unit)
	}
	res.Hint(client, "role", "modbus-client", "modbus", 70)
	res.Hint(server, "role", "modbus-server", "modbus", 70)

	var st *flowState
	if pk.Flow != nil {
		st = pk.Flow.State("modbus", func() any { return &flowState{pending: map[uint32]request{}} }).(*flowState)
	}
	key := uint32(d.TransactionID)<<8 | uint32(d.Unit)
	fcTag := fmt.Sprintf("fc=%d", d.FC)
	txKey := fmt.Sprintf("%d|%d", d.TransactionID, d.Unit)
	var info string
	if !d.Response {
		res.Tags = []string{fcTag}
		res.Txn = &analysis.Txn{Key: txKey, Request: true}
		info = parseRequest(pk, d, pdu)
		if st != nil && d.Address != nil {
			if len(st.pending) >= maxPending {
				clear(st.pending)
			}
			st.pending[key] = request{d.FC, *d.Address}
		}
	} else if b[7]&0x80 != 0 {
		code := byte(0)
		if len(pdu) > 0 {
			code = pdu[0]
		}
		d.Exception = exceptions[code]
		if d.Exception == "" {
			d.Exception = fmt.Sprintf("code %d", code)
		}
		if code == 10 || code == 11 {
			res.Hint(server, "role", "modbus-gateway", "modbus.exception", 80)
		}
		res.Txn = &analysis.Txn{Key: txKey, Outcome: fmt.Sprintf("exception %d", code)}
		info = "exception " + d.Exception
	} else {
		res.Txn = &analysis.Txn{Key: txKey, Outcome: "OK"}
		var req *request
		if st != nil {
			if r, ok := st.pending[key]; ok && r.fc == d.FC {
				req = &r
			}
			delete(st.pending, key)
		}
		info = parseResponse(pk, res, d, device, pdu, req)
	}

	dir := "request"
	if d.Response {
		dir = "response"
	}
	res.Info = strings.TrimSpace(fmt.Sprintf("%s fc=%d %s unit=%d %s", dir, d.FC, d.Function, d.Unit, info))
	if d.MoreADUs > 0 {
		res.Info += fmt.Sprintf(" (+%d ADUs)", d.MoreADUs)
	}
	return res, nil
}

func countADUs(b []byte) int {
	n := 0
	for len(b) >= 8 && b[2] == 0 && b[3] == 0 {
		n++
		l := 6 + int(binary.BigEndian.Uint16(b[4:]))
		if l > len(b) {
			break
		}
		b = b[l:]
	}
	return n
}

func u16(b []byte, i int) (uint16, bool) {
	if len(b) < i+2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(b[i:]), true
}

func parseRequest(pk *analysis.Packet, d *Detail, pdu []byte) string {
	switch d.FC {
	case 1, 2, 3, 4, 15, 16, 23: // start address, quantity (23: read part first)
		a, ok1 := u16(pdu, 0)
		q, ok2 := u16(pdu, 2)
		if !ok1 || !ok2 {
			return ""
		}
		d.Address, d.Quantity = &a, q
		if pk.Opts.Values && (d.FC == 15 || d.FC == 16) && len(pdu) > 5 {
			d.Values = values(d.FC, a, pdu[5:], int(q))
		}
		return fmt.Sprintf("addr=%d qty=%d", a, q)
	case 5, 6:
		a, ok := u16(pdu, 0)
		if !ok {
			return ""
		}
		d.Address = &a
		if v, ok := u16(pdu, 2); ok && pk.Opts.Values {
			d.Values = []string{fmt.Sprintf("%s[%d]=%d", space(d.FC), a, v)}
		}
		return fmt.Sprintf("addr=%d", a)
	case 43:
		if len(pdu) >= 3 && pdu[0] == 14 {
			return fmt.Sprintf("Read Device ID code=%d object=%d", pdu[1], pdu[2])
		}
	}
	return ""
}

// Read Device Identification object IDs → hint fields.
var objects = []struct{ name, field string }{
	{"VendorName", "vendor"}, {"ProductCode", "model"}, {"MajorMinorRevision", "firmware_version"},
	{"VendorUrl", ""}, {"ProductName", "model"}, {"ModelName", "model"}, {"UserApplicationName", "device_name"},
}

func parseResponse(pk *analysis.Packet, res *analysis.Result, d *Detail, device analysis.AssetRef, pdu []byte, req *request) string {
	switch d.FC {
	case 1, 2, 3, 4, 23: // byte count, data
		if len(pdu) < 1 {
			return ""
		}
		data := pdu[1:min(1+int(pdu[0]), len(pdu))]
		if pk.Opts.Values {
			addr := uint16(0)
			if req != nil {
				addr = req.addr
				d.Address = &addr
			}
			d.Values = values(d.FC, addr, data, 0)
		}
		return fmt.Sprintf("%d bytes", pdu[0])
	case 43:
		if len(pdu) >= 6 && pdu[0] == 14 {
			return deviceID(res, d, device, pdu)
		}
	case 17: // byte count, server ID, run indicator, additional data (device specific)
		if len(pdu) < 2 {
			return ""
		}
		d.ServerID = printable(pdu[1:min(1+int(pdu[0]), len(pdu))])
		res.Hint(device, "fingerprint", "modbus-sid:"+d.ServerID, "modbus.report-server-id", 50)
		return d.ServerID
	}
	return ""
}

// deviceID decodes a Read Device Identification response: MEI 14, read
// code, conformity level, more follows, next object, count, objects.
func deviceID(res *analysis.Result, d *Detail, device analysis.AssetRef, pdu []byte) string {
	n, b := int(pdu[5]), pdu[6:]
	d.DeviceID = map[string]string{}
	var parts []string
	for i := 0; i < n && len(b) >= 2; i++ {
		id, l := b[0], int(b[1])
		if 2+l > len(b) {
			break // truncated: keep what we have
		}
		v := analysis.Text(string(b[2 : 2+l]))
		b = b[2+l:]
		name, field := fmt.Sprintf("object-%#x", id), ""
		if int(id) < len(objects) {
			name, field = objects[id].name, objects[id].field
		}
		d.DeviceID[name] = v
		if field != "" {
			conf := 90
			if id == 1 || id == 6 { // product code, application name: less direct
				conf = 70
			}
			res.Hint(device, field, v, "modbus.devid."+strings.ToLower(name), conf)
		}
		if id <= 2 || id == 4 || id == 5 {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func space(fc byte) string {
	switch fc {
	case 1, 5, 15:
		return "coil"
	case 2:
		return "di"
	case 4:
		return "ir"
	}
	return "hr"
}

// values renders register (16-bit) or bit data. want limits bit counts
// (0 = all bits in data).
func values(fc byte, addr uint16, data []byte, want int) []string {
	var out []string
	if fc == 1 || fc == 2 || fc == 15 {
		for i := 0; i < len(data)*8 && len(out) < maxValues && (want == 0 || i < want); i++ {
			out = append(out, fmt.Sprintf("%s[%d]=%d", space(fc), int(addr)+i, data[i/8]>>(i%8)&1))
		}
		return out
	}
	for i := 0; i+1 < len(data) && len(out) < maxValues; i += 2 {
		out = append(out, fmt.Sprintf("%s[%d]=%d", space(fc), int(addr)+i/2, binary.BigEndian.Uint16(data[i:])))
	}
	return out
}

// printable keeps runs of at least 4 printable ASCII characters.
func printable(b []byte) string {
	var runs []string
	start := -1
	for i := 0; i <= len(b); i++ {
		if i < len(b) && b[i] >= 0x20 && b[i] < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 4 {
			runs = append(runs, strings.TrimSpace(string(b[start:i])))
		}
		start = -1
	}
	return analysis.Text(strings.Join(runs, " "))
}
