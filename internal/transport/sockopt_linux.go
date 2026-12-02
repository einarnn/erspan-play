package transport

import "golang.org/x/sys/unix"

const ipv4DFOpt, ipv4DFOff = unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT
