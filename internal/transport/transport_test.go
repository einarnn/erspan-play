package transport

import (
	"context"
	"net/netip"
	"os"
	"testing"
)

func TestMaxInner(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	if got := MaxInner(1500, v4); got != 1464 {
		t.Errorf("v4: %d", got)
	}
	if got := MaxInner(1500, v6); got != 1444 {
		t.Errorf("v6: %d", got)
	}
	if got := MaxInner(1500, netip.MustParseAddr("::ffff:192.0.2.1")); got != 1464 {
		t.Errorf("mapped: %d", got)
	}
	if MaxInnerFragmented(v4) != 65499 || MaxInnerFragmented(v6) != 65519 {
		t.Errorf("fragmented limits: %d %d", MaxInnerFragmented(v4), MaxInnerFragmented(v6))
	}
}

func TestResolve(t *testing.T) {
	ctx := context.Background()
	if a, err := Resolve(ctx, "192.0.2.1", ""); err != nil || a.String() != "192.0.2.1" {
		t.Errorf("literal: %v %v", a, err)
	}
	if _, err := Resolve(ctx, "192.0.2.1", "6"); err == nil {
		t.Error("want family mismatch error")
	}
	if a, err := Resolve(ctx, "localhost", "4"); err != nil || !a.IsLoopback() || !a.Is4() {
		t.Errorf("localhost/4: %v %v", a, err)
	}
}

func TestLookupLoopback(t *testing.T) {
	for _, d := range []string{"127.0.0.1", "::1"} {
		r, err := Lookup(netip.MustParseAddr(d), netip.Addr{})
		if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		if r.MTU <= 0 || r.Interface == "" || !r.Source.IsLoopback() {
			t.Errorf("%s: %+v", d, r)
		}
	}
}

// TestRawSendRoot needs root (or CAP_NET_RAW); it only checks the socket path.
func TestRawSendRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, d := range []string{"127.0.0.1", "::1"} {
		for _, frag := range []bool{false, true} {
			r, err := OpenRaw(Options{Destination: netip.MustParseAddr(d), Fragment: frag})
			if err != nil {
				t.Fatalf("%s frag=%v: %v", d, frag, err)
			}
			if err := r.Send(make([]byte, 64)); err != nil {
				t.Errorf("%s frag=%v send: %v", d, frag, err)
			}
			r.Close()
		}
	}
}
