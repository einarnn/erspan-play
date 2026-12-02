// Package sender implements the capture → ERSPAN encapsulation → transmit pipeline.
package sender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"erspan-generator/internal/capture"
	"erspan-generator/internal/config"
	"erspan-generator/internal/erspan"
	"erspan-generator/internal/transport"
)

// Info describes the resolved parameters of a running sender.
type Info struct {
	Destination string `json:"destination"`
	Source      string `json:"source"`           // tunnel source ("" = kernel's choice, unknown)
	Egress      string `json:"egress_interface"` // interface the route uses
	MTU         int    `json:"mtu"`
	MaxInner    int    `json:"max_inner"`
	Filter      string `json:"filter"` // effective BPF filter
}

type Stats struct {
	At            time.Time `json:"at"`
	Captured      uint64    `json:"captured"`
	Sent          uint64    `json:"sent"`
	SentBytes     uint64    `json:"sent_bytes"` // outer IP payload bytes
	Truncated     uint64    `json:"truncated"`
	SendErrors    uint64    `json:"send_errors"`
	KernelDropped uint64    `json:"kernel_dropped"`
	IfDropped     uint64    `json:"if_dropped"`
	LastError     string    `json:"last_error,omitempty"`
}

// Params are the per-packet encapsulation settings.
type Params struct {
	SessionID uint16
	Index     uint32
	MaxInner  int // inner frames longer than this are truncated (T bit set)
}

type Sender struct {
	src  capture.Source
	tx   transport.Transport
	p    Params
	info Info

	seq                                         uint32
	captured, sent, sentBytes, trunc, sendErrs atomic.Uint64
	lastErr                                     atomic.Value // string
	closeOnce                                   sync.Once
}

// New assembles a sender from an already-open source and transport.
func New(src capture.Source, tx transport.Transport, p Params, info Info) *Sender {
	return &Sender{src: src, tx: tx, p: p, info: info}
}

// Open resolves the destination, discovers the egress MTU, opens the capture
// source (with feedback-loop exclusion) and the raw transport.
func Open(ctx context.Context, c config.Send) (*Sender, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	dst, err := transport.Resolve(ctx, c.Destination, c.Family)
	if err != nil {
		return nil, err
	}
	var src netip.Addr
	if c.Source != "" {
		src = netip.MustParseAddr(c.Source) // validated
	}
	info := Info{Destination: dst.String(), MTU: c.MTU}
	if src.IsValid() {
		info.Source = src.String()
	}
	if r, err := transport.Lookup(dst, src); err == nil {
		info.Source, info.Egress = r.Source.String(), r.Interface
		if info.MTU == 0 {
			info.MTU = r.MTU
		}
	} else if info.MTU == 0 {
		return nil, err
	}

	frag := c.Oversize == config.OversizeFragment
	info.MaxInner = transport.MaxInner(info.MTU, dst)
	if frag {
		info.MaxInner = transport.MaxInnerFragmented(dst)
	}
	if info.MaxInner < 64 {
		return nil, fmt.Errorf("MTU %d leaves no room for frames", info.MTU)
	}

	info.Filter = c.Filter
	if c.Interface != "" {
		info.Filter = capture.SendFilter(c.Filter, dst)
	}
	cs, err := capture.Open(capture.Options{Interface: c.Interface, File: c.ReadFile, Filter: info.Filter, Snaplen: c.Snaplen, Promisc: c.Promiscuous})
	if err != nil {
		return nil, err
	}
	if err := capture.RequireEthernet(cs); err != nil {
		cs.Close()
		return nil, err
	}
	tx, err := transport.OpenRaw(transport.Options{Destination: dst, Source: src, Fragment: frag})
	if err != nil {
		cs.Close()
		return nil, err
	}
	return New(cs, tx, Params{SessionID: uint16(c.SessionID), Index: uint32(c.Index), MaxInner: info.MaxInner}, info), nil
}

func (s *Sender) Info() Info { return s.info }

// Run forwards packets until ctx is cancelled (returns nil), the file source
// is exhausted (returns nil) or the source fails. It closes source and
// transport on return.
func (s *Sender) Run(ctx context.Context) error {
	defer s.close()
	stop := context.AfterFunc(ctx, s.src.Close)
	defer stop()

	buf := make([]byte, erspan.Overhead+s.p.MaxInner)
	for {
		data, ci, err := s.src.ReadPacket()
		switch {
		case err == nil:
		case errors.Is(err, io.EOF), errors.Is(err, capture.ErrClosed):
			return nil
		default:
			return fmt.Errorf("capture: %w", err)
		}
		s.captured.Add(1)

		truncated := ci.CaptureLength < ci.Length
		if len(data) > s.p.MaxInner {
			data, truncated = data[:s.p.MaxInner], true
		}
		if truncated {
			s.trunc.Add(1)
		}
		erspan.HeaderFor(data, s.seq, s.p.SessionID, s.p.Index, truncated).Put(buf)
		s.seq++ // per attempt, so the collector sees failed sends as gaps
		n := copy(buf[erspan.Overhead:], data)
		pkt := buf[:erspan.Overhead+n]
		if err := s.tx.Send(pkt); err != nil {
			s.sendErrs.Add(1)
			s.lastErr.Store(err.Error())
			continue
		}
		s.sent.Add(1)
		s.sentBytes.Add(uint64(len(pkt)))
	}
}

func (s *Sender) close() {
	s.closeOnce.Do(func() {
		s.src.Close()
		s.tx.Close()
	})
}

func (s *Sender) Stats() Stats {
	cs := s.src.Stats()
	st := Stats{
		At: time.Now(), Captured: s.captured.Load(), Sent: s.sent.Load(), SentBytes: s.sentBytes.Load(),
		Truncated: s.trunc.Load(), SendErrors: s.sendErrs.Load(), KernelDropped: cs.Dropped, IfDropped: cs.IfDropped,
	}
	if e, ok := s.lastErr.Load().(string); ok {
		st.LastError = e
	}
	return st
}
