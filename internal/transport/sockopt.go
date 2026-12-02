//go:build linux || darwin

package transport

import (
	"net"

	"golang.org/x/sys/unix"
)

// allowFragmentation clears don't-fragment so the kernel fragments oversized
// packets at the source. (macOS raw sockets default to this already; Linux
// IPv4 raw sockets default to PMTU discovery with DF set.)
func allowFragmentation(c *net.IPConn, v6 bool) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 0)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipv4DFOpt, ipv4DFOff)
		}
	})
	if err != nil {
		return err
	}
	return serr
}
