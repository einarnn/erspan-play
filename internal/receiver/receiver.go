// Package receiver implements capture → reassembly → ERSPAN decapsulation →
// filtering → Record/pcap output.
package receiver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/ip4defrag"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsers/all"
	"erspan-generator/internal/assets"
	"erspan-generator/internal/capture"
	"erspan-generator/internal/config"
	"erspan-generator/internal/erspan"
	"erspan-generator/internal/refdata"
)

type Stats struct {
	At                time.Time                       `json:"at"`
	Received          uint64                          `json:"received"`
	Decoded           uint64                          `json:"decoded"`
	DecodedBytes      uint64                          `json:"decoded_bytes"` // inner frame bytes
	NonERSPAN         uint64                          `json:"non_erspan"`
	Unsupported       uint64                          `json:"unsupported"`
	DecodeErrors      uint64                          `json:"decode_errors"`
	Filtered          uint64                          `json:"filtered"`
	Fragments         uint64                          `json:"fragments"`
	Reassembled       uint64                          `json:"reassembled"`
	ReassemblyDropped uint64                          `json:"reassembly_dropped"`
	SeqLost           uint64                          `json:"seq_lost"`
	SeqReordered      uint64                          `json:"seq_reordered"`
	Written           uint64                          `json:"written"`
	KernelDropped     uint64                          `json:"kernel_dropped"`
	Analyzed          uint64                          `json:"analyzed"` // frames with an application-protocol result
	Parsers           map[string]analysis.ParserStats `json:"parsers,omitempty"`
	LastError         string                          `json:"last_error,omitempty"`
}

type Options struct {
	SessionID int        // config.AnySession = any
	From      netip.Addr // zero = any
	WriteFile string     // pcap of inner frames; "" = none
	Emit      func(Record)
	Analyzer  *analysis.Analyzer // nil = no protocol analysis
	Assets    *assets.Inventory  // nil = no inventory (requires Analyzer)
}

type Info struct {
	Interface string   `json:"interface,omitempty"`
	File      string   `json:"file,omitempty"`
	Filter    string   `json:"filter"`
	Warnings  []string `json:"warnings,omitempty"`
}

type seqKey struct {
	src     netip.Addr
	session uint16
}

type counters struct {
	received, decoded, decodedBytes, nonERSPAN, unsupported, decodeErrors, filtered,
	fragments, reassembled, seqLost, seqReordered, written, reasmDropped, analyzed atomic.Uint64
}

type Receiver struct {
	src  capture.Source
	o    Options
	info Info
	lt   layers.LinkType

	c       counters
	lastErr atomic.Value

	defrag4  *ip4defrag.IPv4Defragmenter
	defrag6  *reasm6
	expected map[seqKey]uint32
	lastGC   time.Time

	file      *os.File
	bw        *bufio.Writer
	pw        *pcapgo.Writer
	lastFlush time.Time

	suppress  []net.PacketConn
	live      bool
	closeOnce sync.Once
}

// Sinks receive receiver output. Nil callbacks are skipped.
type Sinks struct {
	Record func(Record)
	Flow   func(analysis.FlowRecord)
}

// Open opens the capture source described by c and, for live capture, the
// ICMP-suppression sockets. Protocol analysis runs if a.Enabled.
func Open(c config.Recv, a config.Analysis, sinks Sinks) (*Receiver, error) {
	if err := errors.Join(c.Validate(), a.Validate()); err != nil {
		return nil, err
	}
	var an *analysis.Analyzer
	var inv *assets.Inventory
	if a.Enabled {
		db, err := refdata.Default()
		if a.RefdataDir != "" {
			db, err = refdata.Load(a.RefdataDir)
		}
		if err != nil {
			return nil, err
		}
		if an, err = analysis.NewAnalyzer(all.Parsers(db), a, analysis.Sinks{Flow: sinks.Flow}); err != nil {
			return nil, err
		}
		inv = assets.New(db, assets.Config{RouterIPThreshold: a.RouterIPThreshold})
	}
	iface := c.Interface
	if iface == "" && c.ReadFile == "" {
		iface = capture.DefaultRecvInterface()
		if iface == "" {
			return nil, errors.New("recv: interface is required on this platform")
		}
	}
	src, err := capture.Open(capture.Options{Interface: iface, File: c.ReadFile, Filter: capture.RecvFilter, Snaplen: 262144})
	if err != nil {
		return nil, err
	}
	o := Options{SessionID: c.SessionID, WriteFile: c.WriteFile, Emit: sinks.Record, Analyzer: an, Assets: inv}
	if c.From != "" {
		o.From = netip.MustParseAddr(c.From).Unmap() // validated
	}
	r, err := New(src, o)
	if err != nil {
		src.Close()
		return nil, err
	}
	r.info = Info{Interface: iface, File: c.ReadFile, Filter: capture.RecvFilter}
	r.live = iface != ""
	if iface != "" {
		r.openSuppression()
	}
	return r, nil
}

// openSuppression holds raw GRE sockets open so the kernel does not answer
// each received GRE packet with ICMP protocol-unreachable. They must be
// drained: Linux only treats a packet as delivered to a raw socket if it was
// actually queued, so a full receive buffer brings the ICMP errors back.
func (r *Receiver) openSuppression() {
	for _, n := range []struct{ net, addr string }{{"ip4:gre", "0.0.0.0"}, {"ip6:gre", "::"}} {
		pc, err := net.ListenPacket(n.net, n.addr)
		if err != nil {
			r.info.Warnings = append(r.info.Warnings,
				fmt.Sprintf("could not open %s socket (%v): the kernel may send ICMP protocol-unreachable to senders", n.net, err))
			continue
		}
		if ipc, ok := pc.(*net.IPConn); ok {
			_ = ipc.SetReadBuffer(4 << 20)
		}
		r.suppress = append(r.suppress, pc)
		go func() {
			buf := make([]byte, 65536)
			for {
				if _, _, err := pc.ReadFrom(buf); err != nil {
					return // closed
				}
			}
		}()
	}
}

// New builds a receiver over an open source.
func New(src capture.Source, o Options) (*Receiver, error) {
	r := &Receiver{
		src: src, o: o, lt: src.LinkType(),
		defrag4: ip4defrag.NewIPv4Defragmenter(), defrag6: newReasm6(),
		expected: map[seqKey]uint32{},
	}
	if o.WriteFile != "" {
		f, err := os.Create(o.WriteFile)
		if err != nil {
			return nil, err
		}
		r.file, r.bw = f, bufio.NewWriterSize(f, 256<<10)
		r.pw = pcapgo.NewWriter(r.bw)
		if err := r.pw.WriteFileHeader(262144, layers.LinkTypeEthernet); err != nil {
			f.Close()
			return nil, err
		}
	}
	return r, nil
}

func (r *Receiver) Info() Info { return r.info }

// Warn adds a warning to Info. Call it before Run.
func (r *Receiver) Warn(s string) { r.info.Warnings = append(r.info.Warnings, s) }

// Assets is the asset inventory, or nil when analysis is off.
func (r *Receiver) Assets() *assets.Inventory { return r.o.Assets }

// Flows snapshots up to limit active flows (0 = all), most recent first;
// nil when analysis is off.
func (r *Receiver) Flows(limit int) []analysis.FlowRecord {
	if r.o.Analyzer == nil {
		return nil
	}
	return r.o.Analyzer.Flows().Snapshot(limit)
}

// Run processes packets until ctx is cancelled, the file ends, or the source
// fails. It closes the source and output file on return.
func (r *Receiver) Run(ctx context.Context) error {
	defer r.close()
	stop := context.AfterFunc(ctx, r.src.Close)
	defer stop()
	if an := r.o.Analyzer; an != nil {
		defer an.Close() // flush flows
		if r.live {
			tctx, cancel := context.WithCancel(ctx)
			defer cancel()
			go func() {
				t := time.NewTicker(time.Second)
				defer t.Stop()
				for {
					select {
					case <-tctx.Done():
						return
					case now := <-t.C:
						an.Tick(now)
					}
				}
			}()
		}
	}
	for {
		data, ci, err := r.src.ReadPacket()
		switch {
		case err == nil:
		case errors.Is(err, io.EOF), errors.Is(err, capture.ErrClosed):
			return nil
		default:
			return fmt.Errorf("capture: %w", err)
		}
		r.c.received.Add(1)
		r.handle(data, ci)
	}
}

func (r *Receiver) handle(data []byte, ci gopacket.CaptureInfo) {
	ts := ci.Timestamp
	if ts.Sub(r.lastGC) > time.Second {
		r.defrag4.DiscardOlderThan(ts.Add(-reasmTimeout))
		r.defrag6.expire(ts)
		r.lastGC = ts
	}

	p := gopacket.NewPacket(data, r.lt, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	var outerSrc, outerDst net.IP
	var payload []byte

	nl := p.NetworkLayer()
	switch ip := nl.(type) {
	case *layers.IPv4:
		outerSrc, outerDst = ip.SrcIP, ip.DstIP
		if ip.Protocol != layers.IPProtocolGRE {
			r.c.nonERSPAN.Add(1)
			return
		}
		if ip.Flags&layers.IPv4MoreFragments != 0 || ip.FragOffset != 0 {
			r.c.fragments.Add(1)
			out, err := r.defrag4.DefragIPv4WithTimestamp(ip, ts)
			if err != nil {
				r.c.reasmDropped.Add(1)
				return
			}
			if out == nil {
				return // awaiting more fragments
			}
			r.c.reassembled.Add(1)
			payload = out.Payload
		} else {
			payload = ip.Payload
		}
	case *layers.IPv6:
		outerSrc, outerDst = ip.SrcIP, ip.DstIP
		switch ip.NextHeader {
		case layers.IPProtocolGRE:
			payload = ip.Payload
		case layers.IPProtocolIPv6Fragment:
			r.c.fragments.Add(1)
			f, ok := p.Layer(layers.LayerTypeIPv6Fragment).(*layers.IPv6Fragment)
			if !ok {
				r.c.decodeErrors.Add(1)
				return
			}
			dropped := r.defrag6.dropped
			pl, next, done := r.defrag6.add(ip, f, ts)
			r.c.reasmDropped.Add(r.defrag6.dropped - dropped)
			if !done {
				return
			}
			r.c.reassembled.Add(1)
			if next != layers.IPProtocolGRE {
				r.c.nonERSPAN.Add(1)
				return
			}
			payload = pl
		default:
			r.c.nonERSPAN.Add(1)
			return
		}
	default:
		r.c.decodeErrors.Add(1)
		return
	}

	h, inner, err := erspan.Parse(payload)
	switch {
	case errors.Is(err, erspan.ErrNotERSPAN):
		r.c.nonERSPAN.Add(1)
		return
	case errors.Is(err, erspan.ErrUnsupported):
		r.c.unsupported.Add(1)
		return
	case err != nil:
		r.c.decodeErrors.Add(1)
		return
	}

	src, _ := netip.AddrFromSlice(outerSrc)
	src = src.Unmap()
	if (r.o.SessionID != config.AnySession && int(h.SessionID) != r.o.SessionID) ||
		(r.o.From.IsValid() && src != r.o.From) {
		r.c.filtered.Add(1)
		return
	}
	r.trackSeq(seqKey{src, h.SessionID}, h.Seq)

	r.c.decoded.Add(1)
	r.c.decodedBytes.Add(uint64(len(inner)))
	if r.pw != nil {
		r.write(ts, inner)
	}
	if r.o.Emit == nil && r.o.Analyzer == nil {
		return
	}
	rec, gp := newRecord(h, inner)
	rec.Time, rec.OuterSrc, rec.OuterDst = ts, src.String(), outerDst.String()
	if an := r.o.Analyzer; an != nil {
		pk := analysis.NewPacket(gp, ts, h.SessionID, h.VLAN, h.Truncated)
		if rec.App = an.Process(pk); rec.App != nil {
			r.c.analyzed.Add(1)
		}
		if r.o.Assets != nil {
			r.o.Assets.Observe(pk, rec.App)
		}
	}
	if r.o.Emit != nil {
		r.o.Emit(rec)
	}
}

// trackSeq detects loss (forward jumps) and reordering/duplication (backward
// or repeated sequence numbers), tolerating 32-bit wrap.
func (r *Receiver) trackSeq(k seqKey, seq uint32) {
	exp, seen := r.expected[k]
	switch d := int32(seq - exp); {
	case !seen || d == 0:
	case d > 0:
		r.c.seqLost.Add(uint64(d))
		if r.o.Analyzer != nil {
			r.o.Analyzer.NoteLoss(k.session, uint64(d))
		}
	default:
		r.c.seqReordered.Add(1)
		return
	}
	r.expected[k] = seq + 1
}

func (r *Receiver) write(ts time.Time, inner []byte) {
	ci := gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(inner), Length: len(inner)}
	if err := r.pw.WritePacket(ci, inner); err != nil {
		r.lastErr.Store("write pcap: " + err.Error())
		return
	}
	r.c.written.Add(1)
	if now := time.Now(); now.Sub(r.lastFlush) > time.Second {
		_ = r.bw.Flush()
		r.lastFlush = now
	}
}

func (r *Receiver) close() {
	r.closeOnce.Do(func() {
		r.src.Close()
		for _, s := range r.suppress {
			s.Close()
		}
		if r.file != nil {
			if err := r.bw.Flush(); err != nil {
				r.lastErr.Store("write pcap: " + err.Error())
			}
			r.file.Close()
		}
	})
}

func (r *Receiver) Stats() Stats {
	c := &r.c
	st := Stats{
		At: time.Now(), Received: c.received.Load(), Decoded: c.decoded.Load(), DecodedBytes: c.decodedBytes.Load(),
		NonERSPAN: c.nonERSPAN.Load(), Unsupported: c.unsupported.Load(), DecodeErrors: c.decodeErrors.Load(),
		Filtered: c.filtered.Load(), Fragments: c.fragments.Load(), Reassembled: c.reassembled.Load(),
		ReassemblyDropped: c.reasmDropped.Load(), SeqLost: c.seqLost.Load(), SeqReordered: c.seqReordered.Load(),
		Written: c.written.Load(), KernelDropped: r.src.Stats().Dropped, Analyzed: c.analyzed.Load(),
	}
	if r.o.Analyzer != nil {
		st.Parsers = r.o.Analyzer.Registry().Stats()
	}
	if e, ok := r.lastErr.Load().(string); ok {
		st.LastError = e
	}
	return st
}
