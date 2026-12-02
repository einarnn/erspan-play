// Package transport sends GRE payloads to a destination over raw IP sockets.
// The kernel builds the outer IPv4/IPv6 header, picks the source address
// (unless pinned), resolves neighbours and fragments where permitted.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"erspan-generator/internal/erspan"
	"erspan-generator/internal/privilege"
)

const (
	IPv4HeaderLen = 20
	IPv6HeaderLen = 40
	// MaxIPPayload bounds a single (possibly fragmented) IP packet's payload.
	MaxIPPayload = 65535 - IPv4HeaderLen
)

// Transport transmits one GRE packet (GRE header onwards) per call.
type Transport interface {
	Send(gre []byte) error
	Close() error
}

type Options struct {
	Destination netip.Addr
	Source      netip.Addr // optional; zero = kernel chooses
	Fragment    bool       // allow IP fragmentation of oversized packets
}

// Raw is a Transport over a raw ip4:gre / ip6:gre socket.
type Raw struct {
	conn *net.IPConn
	dst  *net.IPAddr
}

// OpenRaw opens a raw GRE socket for o.Destination's address family.
func OpenRaw(o Options) (*Raw, error) {
	dst := o.Destination.Unmap()
	network := "ip4:gre"
	if dst.Is6() {
		network = "ip6:gre"
	}
	laddr := ""
	if o.Source.IsValid() {
		laddr = o.Source.Unmap().String()
	}
	pc, err := net.ListenPacket(network, laddr)
	if err != nil {
		return nil, privilege.Hint(fmt.Errorf("open raw %s socket: %w", network, err))
	}
	conn := pc.(*net.IPConn)
	_ = conn.SetWriteBuffer(4 << 20)
	_ = conn.SetReadBuffer(4096) // we never read; incoming GRE copies are discarded by the kernel
	if o.Fragment {
		if err := allowFragmentation(conn, dst.Is6()); err != nil {
			conn.Close()
			return nil, fmt.Errorf("enable fragmentation: %w", err)
		}
	}
	return &Raw{conn: conn, dst: &net.IPAddr{IP: dst.AsSlice()}}, nil
}

func (r *Raw) Send(gre []byte) error {
	_, err := r.conn.WriteToIP(gre, r.dst)
	return err
}

func (r *Raw) Close() error { return r.conn.Close() }

// Resolve turns a literal or hostname into an address, honouring family
// ("", "4", "6").
func Resolve(ctx context.Context, dest, family string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(dest); err == nil {
		a = a.Unmap()
		if (family == "4" && !a.Is4()) || (family == "6" && !a.Is6()) {
			return netip.Addr{}, fmt.Errorf("%s is not an IPv%s address", dest, family)
		}
		return a, nil
	}
	network := "ip" + family
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, network, dest)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %s: %w", dest, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve %s: no %s addresses", dest, network)
	}
	return addrs[0].Unmap(), nil
}

// Route describes how the kernel will reach a destination.
type Route struct {
	Source    netip.Addr
	Interface string
	MTU       int
}

// Lookup asks the kernel which source address and interface it would use for
// dst (a UDP "connect" sends nothing on the wire).
func Lookup(dst, src netip.Addr) (Route, error) {
	var laddr *net.UDPAddr
	if src.IsValid() {
		laddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(src.Unmap(), 0))
	}
	c, err := net.DialUDP("udp", laddr, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst.Unmap(), 9)))
	if err != nil {
		return Route{}, fmt.Errorf("no route to %s: %w", dst, err)
	}
	defer c.Close()
	local := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()

	ifs, err := net.Interfaces()
	if err != nil {
		return Route{}, err
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap() == local {
					return Route{Source: local, Interface: ifc.Name, MTU: ifc.MTU}, nil
				}
			}
		}
	}
	return Route{}, errors.New("cannot determine egress interface for " + dst.String() + " (set mtu explicitly)")
}

// OuterHeaderLen is the IP header size for the destination's family.
func OuterHeaderLen(dst netip.Addr) int {
	if dst.Unmap().Is6() {
		return IPv6HeaderLen
	}
	return IPv4HeaderLen
}

// MaxInner is the largest inner frame that fits in one outer packet of the
// given MTU without fragmentation.
func MaxInner(mtu int, dst netip.Addr) int {
	return mtu - OuterHeaderLen(dst) - erspan.Overhead
}

// MaxInnerFragmented is the largest inner frame that fits in a single IP
// datagram at all (fragmentation permitted).
func MaxInnerFragmented(dst netip.Addr) int {
	if dst.Unmap().Is6() {
		return 65535 - erspan.Overhead // IPv6 payload length excludes the header
	}
	return MaxIPPayload - erspan.Overhead
}
