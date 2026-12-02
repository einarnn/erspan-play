// Package privilege turns permission failures into actionable errors.
package privilege

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
)

// Hint annotates err with how to obtain the required privileges if it looks
// like a permission failure; other errors are returned unchanged.
func Hint(err error) error {
	if err == nil || !isPerm(err) {
		return err
	}
	hint := "run as root, or: sudo setcap cap_net_raw,cap_net_admin+eip $(command -v erspan)"
	if runtime.GOOS == "darwin" {
		hint = "run with sudo (raw sockets need root; capture needs /dev/bpf* access, e.g. Wireshark's ChmodBPF)"
	}
	return fmt.Errorf("%w (%s)", err, hint)
}

func isPerm(err error) bool {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return true
	}
	// libpcap errors are plain strings.
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "permission") || strings.Contains(msg, "not permitted")
}
