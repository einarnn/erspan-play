// Package capture wraps libpcap live and offline sources.
package capture

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"

	"erspan-generator/internal/privilege"
)

// ErrClosed is returned by ReadPacket after Close.
var ErrClosed = errors.New("capture: source closed")

// RecvFilter selects GRE over IPv4/IPv6, plus IPv6 fragments (which may carry GRE).
const RecvFilter = "ip proto 47 or ip6 proto 47 or ip6 proto 44"

// readTimeout bounds how long Close waits for a blocked read.
const readTimeout = 200 * time.Millisecond

type Options struct {
	Interface string // live capture interface
	File      string // pcap/pcapng file (mutually exclusive with Interface)
	Filter    string // BPF expression, may be empty
	Snaplen   int
	Promisc   bool
}

type Stats struct {
	Received  uint64 `json:"received"`
	Dropped   uint64 `json:"dropped"`
	IfDropped uint64 `json:"if_dropped"`
}

// Source yields captured frames. ReadPacket returns io.EOF at the end of a
// file and ErrClosed after Close. Implementations are safe for one reader
// goroutine plus a concurrent Close.
type Source interface {
	ReadPacket() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
	Stats() Stats
	Close()
}

type pcapSource struct {
	h      *pcap.Handle
	live   bool
	closed atomic.Bool

	mu    sync.Mutex // serialises Stats with Close (pcap_stats on a closed handle is use-after-free)
	final Stats      // counters captured at Close
}

// Open opens a live interface or a file according to o.
func Open(o Options) (Source, error) {
	var h *pcap.Handle
	var err error
	switch {
	case o.File != "" && o.Interface != "":
		return nil, errors.New("capture: interface and file are mutually exclusive")
	case o.File != "":
		h, err = pcap.OpenOffline(o.File)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", o.File, err)
		}
	case o.Interface != "":
		h, err = openLive(o)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("capture: no interface or file given")
	}
	if o.Filter != "" {
		if err := h.SetBPFFilter(o.Filter); err != nil {
			h.Close()
			return nil, fmt.Errorf("BPF filter %q: %w", o.Filter, err)
		}
	}
	return &pcapSource{h: h, live: o.File == ""}, nil
}

func openLive(o Options) (*pcap.Handle, error) {
	in, err := pcap.NewInactiveHandle(o.Interface)
	if err != nil {
		return nil, privilege.Hint(fmt.Errorf("open %s: %w", o.Interface, err))
	}
	defer in.CleanUp()
	snap := o.Snaplen
	if snap == 0 {
		snap = 65535
	}
	for _, step := range []error{
		in.SetSnapLen(snap),
		in.SetPromisc(o.Promisc),
		in.SetTimeout(readTimeout),
		in.SetImmediateMode(true),
		in.SetBufferSize(8 << 20),
	} {
		if step != nil {
			return nil, fmt.Errorf("configure %s: %w", o.Interface, step)
		}
	}
	h, err := in.Activate()
	if err != nil {
		return nil, privilege.Hint(fmt.Errorf("activate %s: %w", o.Interface, err))
	}
	return h, nil
}

func (s *pcapSource) ReadPacket() ([]byte, gopacket.CaptureInfo, error) {
	for {
		if s.closed.Load() {
			return nil, gopacket.CaptureInfo{}, ErrClosed
		}
		data, ci, err := s.h.ReadPacketData()
		switch {
		case err == nil:
			return data, ci, nil
		case errors.Is(err, pcap.NextErrorTimeoutExpired):
			continue
		case s.closed.Load():
			return nil, ci, ErrClosed
		default:
			return nil, ci, err // io.EOF for files
		}
	}
}

func (s *pcapSource) LinkType() layers.LinkType { return s.h.LinkType() }

func (s *pcapSource) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return s.final
	}
	return s.statsLocked()
}

func (s *pcapSource) statsLocked() Stats {
	if !s.live {
		return Stats{}
	}
	st, err := s.h.Stats()
	if err != nil {
		return Stats{}
	}
	return Stats{Received: uint64(st.PacketsReceived), Dropped: uint64(st.PacketsDropped), IfDropped: uint64(st.PacketsIfDropped)}
}

func (s *pcapSource) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return
	}
	s.final = s.statsLocked()
	s.closed.Store(true)
	// pcap.Handle serialises Close with an in-flight read, which returns
	// within readTimeout.
	s.h.Close()
}

// SendFilter combines the user's filter with an exclusion of our own ERSPAN
// output to dst, preventing a capture/transmit feedback loop.
func SendFilter(user string, dst netip.Addr) string {
	ipKw := "ip"
	if dst.Unmap().Is6() {
		ipKw = "ip6"
	}
	excl := fmt.Sprintf("not (%s proto 47 and dst host %s)", ipKw, dst.Unmap())
	if user == "" {
		return excl
	}
	return fmt.Sprintf("(%s) and %s", user, excl)
}

// DefaultRecvInterface is used when receive mode has neither interface nor file.
func DefaultRecvInterface() string {
	if runtime.GOOS == "linux" {
		return "any"
	}
	return ""
}

// RequireEthernet errors unless src delivers Ethernet frames.
func RequireEthernet(src Source) error {
	if lt := src.LinkType(); lt != layers.LinkTypeEthernet {
		return fmt.Errorf("link type %s is not Ethernet; ERSPAN can only carry Ethernet frames (choose a physical/veth/bridge interface, not loopback or 'any')", lt)
	}
	return nil
}

type Interface struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Addresses   []string `json:"addresses"`
	MTU         int      `json:"mtu"`
	Up          bool     `json:"up"`
	Loopback    bool     `json:"loopback"`
}

// Interfaces lists libpcap-capturable interfaces with OS details.
func Interfaces() ([]Interface, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(devs))
	for _, d := range devs {
		i := Interface{Name: d.Name, Description: d.Description}
		for _, a := range d.Addresses {
			if a.IP != nil {
				i.Addresses = append(i.Addresses, a.IP.String())
			}
		}
		if ni, err := net.InterfaceByName(d.Name); err == nil {
			i.MTU = ni.MTU
			i.Up = ni.Flags&net.FlagUp != 0
			i.Loopback = ni.Flags&net.FlagLoopback != 0
		}
		out = append(out, i)
	}
	return out, nil
}
