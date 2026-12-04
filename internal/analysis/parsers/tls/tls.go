// Package tls decodes the plaintext part of TLS handshakes: ClientHello (SNI,
// ALPN, the NPF tls/1 fingerprint), ServerHello (negotiated version and
// cipher) and, for TLS 1.0-1.2, the certificates. Everything after
// ChangeCipherSpec or the first application-data record is only labelled.
//
// Unlike the other parsers this one reassembles: modern ClientHellos (with
// post-quantum key shares) exceed one segment, and certificate chains span
// several. Reassembly is per direction, in sequence order only, limited to
// the handshake and to maxStream bytes; a gap, a truncated frame or the limit
// ends it, and whatever is buffered is then decoded as far as it goes.
package tls

import (
	ctls "crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"erspan-generator/internal/analysis"
)

type Parser struct{}

func New() *Parser { return &Parser{} }

func (*Parser) Name() string                     { return "tls" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportTCP} }
func (*Parser) DefaultPorts() []uint16           { return []uint16{443, 2762, 2083, 853, 6514} }

const (
	maxRecord  = 1<<14 + 2048 // TLSCiphertext limit
	maxMessage = 1 << 16      // handshake message accepted for decoding
	maxStream  = 1 << 16      // bytes reassembled per direction
)

// services labels a TLS server by its port.
var services = map[uint16]string{443: "https", 2762: "dicom-tls", 2083: "radsec", 853: "dot", 6514: "syslog-tls"}

const (
	recCCS       = 20
	recAlert     = 21
	recHandshake = 22
	recAppData   = 23
)

var recordNames = map[byte]string{recCCS: "ChangeCipherSpec", recAlert: "Alert", recHandshake: "Handshake",
	recAppData: "ApplicationData", 24: "Heartbeat"}

const (
	hsClientHello = 1
	hsServerHello = 2
	hsCertificate = 11
)

var messageNames = map[byte]string{0: "HelloRequest", hsClientHello: "ClientHello", hsServerHello: "ServerHello",
	4: "NewSessionTicket", 8: "EncryptedExtensions", hsCertificate: "Certificate", 12: "ServerKeyExchange",
	13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify", 16: "ClientKeyExchange",
	20: "Finished", 22: "CertificateStatus"}

var alertNames = map[byte]string{0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
	40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
	45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
	49: "access_denied", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
	71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
	109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
	116: "certificate_required", 120: "no_application_protocol"}

func versionName(v uint16) string { return ctls.VersionName(v) }
func cipherName(c uint16) string  { return ctls.CipherSuiteName(c) }

func name(m map[byte]string, b byte) string {
	if n, ok := m[b]; ok {
		return n
	}
	return fmt.Sprint(b)
}

// header reports whether b starts with a plausible TLS record header.
func header(b []byte) (typ byte, n int, ok bool) {
	if len(b) < 5 || b[0] < recCCS || b[0] > 24 || b[1] != 3 || b[2] > 4 {
		return 0, 0, false
	}
	n = int(binary.BigEndian.Uint16(b[3:]))
	return b[0], n, n <= maxRecord
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	b := pk.Payload
	typ, n, ok := header(b)
	switch {
	case !ok:
		return 0
	case typ == recHandshake && len(b) > 5 && (b[5] == hsClientHello || b[5] == hsServerHello) && n >= 4:
		return 90
	case 5+n == len(b), 5+n > len(b): // one record, or one continuing past the segment
		return 60
	default:
		_, _, next := header(b[5+n:])
		if next {
			return 60
		}
	}
	return 0
}

// Detail is the per-segment TLS summary.
type Detail struct {
	Records     []string     `json:"records,omitempty"`  // record headers in this segment
	Messages    []string     `json:"messages,omitempty"` // handshake messages completed in this segment
	ClientHello *ClientHello `json:"client_hello,omitempty"`
	ServerHello *ServerHello `json:"server_hello,omitempty"`
	Certificate *Cert        `json:"certificate,omitempty"`
	Alert       string       `json:"alert,omitempty"`
	Service     string       `json:"service,omitempty"`     // server port label
	Reassembled bool         `json:"reassembled,omitempty"` // a message began in an earlier segment
	Partial     bool         `json:"partial,omitempty"`     // a message was decoded from a cut-short stream
	Encrypted   bool         `json:"encrypted,omitempty"`   // past the plaintext handshake
}

type message struct {
	typ      byte
	body     []byte
	complete bool
}

// direction is one side's handshake reassembly. Record bodies are moved
// into hs as they arrive, so handshake messages complete independently of
// record boundaries (servers put ServerHello and Certificate in one record).
type direction struct {
	buf       []byte // a partial record header
	hs        []byte // unconsumed handshake bytes
	alert     []byte
	recType   byte
	recLeft   int    // body bytes of the current record still to come
	next      uint32 // next expected TCP sequence number
	ingested  int
	started   bool
	done      bool // nothing more is reassembled
	encrypted bool
}

type segment struct {
	records []byte // record headers seen
	msgs    []message
	alert   []byte
	valid   bool // the segment (or the stream it extends) is TLS
	hs      bool // a handshake record header was seen
}

// stop ends reassembly, handing on a partly received handshake message.
func (d *direction) stop(out *segment) {
	if len(d.hs) >= 4 {
		out.msgs = append(out.msgs, message{typ: d.hs[0], body: d.hs[4:min(4+u24(d.hs[1:]), len(d.hs))]})
	}
	d.buf, d.hs, d.alert, d.done = nil, nil, nil, true
}

// pending names the handshake message being reassembled, if any.
func (d *direction) pending() string {
	if len(d.hs) > 0 {
		return name(messageNames, d.hs[0])
	}
	return ""
}

// feed adds a segment to the stream and returns what it completed.
func (d *direction) feed(pk *analysis.Packet) (out segment, reassembled bool) {
	var seq uint32
	if pk.TCP != nil {
		seq = pk.TCP.Seq
	}
	p := pk.Payload
	if d.done {
		_, _, out.valid = header(p)
		return out, false
	}
	if !d.started {
		d.started, d.next = true, seq
	}
	switch diff := int32(seq - d.next); {
	case diff < 0: // retransmission: already processed
		out.valid = true
		return out, false
	case diff > 0: // gap
		d.stop(&out)
		_, _, out.valid = header(p)
		return out, false
	}
	reassembled = len(d.hs) > 0
	out.valid = d.ingested > 0 // continuing a stream that was valid so far
	d.next += uint32(len(p))
	d.ingested += len(p)
	for !d.done && len(p) > 0 {
		if d.recLeft == 0 {
			need := 5 - len(d.buf)
			d.buf = append(d.buf, p[:min(need, len(p))]...)
			p = p[min(need, len(p)):]
			if len(d.buf) < 5 {
				break
			}
			typ, n, ok := header(d.buf)
			d.buf = d.buf[:0]
			if !ok {
				d.stop(&out)
				break
			}
			out.valid = true
			out.records = append(out.records, typ)
			out.hs = out.hs || typ == recHandshake
			if typ == recCCS || typ == recAppData { // encrypted from here on
				d.encrypted = true
				d.stop(&out)
				break
			}
			d.recType, d.recLeft = typ, n
			continue
		}
		chunk := p[:min(d.recLeft, len(p))]
		p, d.recLeft = p[len(chunk):], d.recLeft-len(chunk)
		switch d.recType {
		case recHandshake:
			d.hs = append(d.hs, chunk...)
			d.messages(&out)
		case recAlert:
			if d.alert = append(d.alert, chunk...); d.recLeft == 0 {
				out.alert, d.alert = d.alert, nil
			}
		}
	}
	if !d.done && (pk.Incomplete() || d.ingested > maxStream) {
		d.stop(&out)
	}
	if !d.done && len(d.buf) == 0 {
		d.buf = nil
	}
	return out, reassembled && len(out.msgs) > 0
}

func (d *direction) messages(out *segment) {
	for len(d.hs) >= 4 {
		n := u24(d.hs[1:])
		if n > maxMessage {
			d.stop(out)
			return
		}
		if len(d.hs) < 4+n {
			return
		}
		out.msgs = append(out.msgs, message{typ: d.hs[0], body: d.hs[4 : 4+n], complete: true})
		d.hs = d.hs[4+n:]
	}
	if len(d.hs) == 0 {
		d.hs = nil
	}
}

type flowState struct {
	dir         [2]direction
	tls         bool // a TLS record has been seen on this flow
	clientDir   int  // direction of the last ClientHello
	awaitingSrv bool // ClientHello not yet answered
}

func (p *Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	st := &flowState{}
	if pk.Flow != nil {
		st = pk.Flow.State(p.Name(), func() any { return &flowState{} }).(*flowState)
	}
	di := 1
	if pk.FromClient() {
		di = 0
	}
	d := &st.dir[di]
	seg, reassembled := d.feed(pk)
	if !seg.valid && !st.tls {
		return nil, errors.New("tls: not a TLS record")
	}
	st.tls = true
	det := &Detail{Reassembled: reassembled, Encrypted: d.encrypted && len(seg.msgs) == 0}
	res := &analysis.Result{Confidence: 60, Detail: det}
	if len(seg.records) > 0 {
		res.Confidence = 70
	}
	if seg.hs || len(seg.msgs) > 0 {
		res.Confidence = 90
	}
	for _, r := range seg.records {
		det.Records = append(det.Records, name(recordNames, r))
	}
	var info []string
	for _, m := range seg.msgs {
		mn := name(messageNames, m.typ)
		if !m.complete {
			det.Partial = true
			mn += " (partial)"
		}
		det.Messages = append(det.Messages, mn)
		switch m.typ {
		case hsClientHello:
			if s := p.clientHello(pk, st, di, m, res, det); s != "" {
				mn += " " + s
			}
		case hsServerHello:
			if s := p.serverHello(pk, st, di, m, res, det); s != "" {
				mn += " " + s
			}
		case hsCertificate:
			if c, n, ok := parseCertificates(m.body); ok && c != nil {
				det.Certificate = describe(c, n)
				certHints(res, pk.Sender(), c)
				mn += " CN=" + analysis.Text(c.Subject.CommonName)
			}
		}
		info = append(info, mn)
	}
	if len(seg.alert) == 2 {
		det.Alert = map[byte]string{1: "warning ", 2: "fatal "}[seg.alert[0]] + name(alertNames, seg.alert[1])
		info = append(info, "Alert "+det.Alert)
		if seg.alert[0] == 2 && st.awaitingSrv && di != st.clientDir {
			st.awaitingSrv = false
			res.Txn = &analysis.Txn{Key: "hello", Outcome: "alert " + name(alertNames, seg.alert[1])}
		}
	}
	if pm := d.pending(); pm != "" && !d.done {
		info = append(info, pm+" (continues)")
	}
	switch {
	case len(info) > 0:
		res.Info = strings.Join(info, ", ")
	case det.Encrypted || d.encrypted:
		res.Info = "encrypted"
		det.Encrypted = true
	case len(det.Records) > 0:
		res.Info = strings.Join(det.Records, ", ")
	default:
		res.Info = "continuation"
	}
	return res, nil
}

func (p *Parser) clientHello(pk *analysis.Packet, st *flowState, di int, m message, res *analysis.Result, det *Detail) string {
	h, ok := parseClientHello(m.body, m.complete)
	if !ok {
		return ""
	}
	det.ClientHello = h
	st.clientDir, st.awaitingSrv = di, true
	res.Txn = &analysis.Txn{Key: "hello", Request: true}
	res.Tags = append(res.Tags, "ClientHello")
	var s []string
	if h.SNI != "" {
		res.Tags = append(res.Tags, "sni:"+h.SNI)
		res.Hint(pk.Sender(), "domain", h.SNI, "tls.sni", 30)
		res.Hint(pk.Receiver(), "hostname", h.SNI, "tls.sni", 40)
		s = append(s, "sni="+h.SNI)
	}
	if len(h.ALPN) > 0 {
		s = append(s, "alpn="+strings.Join(h.ALPN, ","))
	}
	if h.Fingerprint != "" && pk.Sender() != (analysis.AssetRef{}) {
		// Not passed through Text: it is our own hex string and routinely
		// longer than Text's cap.
		res.Hints = append(res.Hints, analysis.Hint{Subject: pk.Sender(), Field: "fingerprint",
			Value: h.Fingerprint, Source: "tls.npf", Confidence: 60})
	}
	return strings.Join(s, " ")
}

func (p *Parser) serverHello(pk *analysis.Packet, st *flowState, di int, m message, res *analysis.Result, det *Detail) string {
	s, ok := parseServerHello(m.body)
	if !ok {
		return ""
	}
	det.ServerHello = s
	outcome := s.Version
	if s.HelloRetry {
		outcome = "HelloRetryRequest"
	}
	if st.awaitingSrv && di != st.clientDir || pk.Flow == nil {
		st.awaitingSrv = false
		res.Txn = &analysis.Txn{Key: "hello", Outcome: outcome}
	}
	if svc := services[pk.SrcPort]; svc != "" {
		det.Service = svc
		res.Hint(pk.Sender(), "service", svc, "tls.port", 50)
	}
	if s.HelloRetry {
		return "HelloRetryRequest"
	}
	return s.Version + " " + s.CipherSuite
}
