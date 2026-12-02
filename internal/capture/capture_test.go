package capture

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"erspan-generator/internal/testutil"
)

// compiles checks a filter against a real offline handle. pcap.CompileBPFFilter
// is avoided: it closes a pcap_open_dead handle via pcap_breakloop, which
// segfaults on macOS libpcap.
func compiles(t *testing.T, expr string) error {
	t.Helper()
	src, err := Open(Options{File: fixture(t), Filter: expr})
	if err == nil {
		src.Close()
	}
	return err
}

func TestSendFilter(t *testing.T) {
	cases := []struct {
		user, dst, want string
	}{
		{"", "192.0.2.1", "not (ip proto 47 and dst host 192.0.2.1)"},
		{"tcp port 80", "192.0.2.1", "(tcp port 80) and not (ip proto 47 and dst host 192.0.2.1)"},
		{"", "2001:db8::1", "not (ip6 proto 47 and dst host 2001:db8::1)"},
		{"", "::ffff:192.0.2.1", "not (ip proto 47 and dst host 192.0.2.1)"},
	}
	for _, c := range cases {
		got := SendFilter(c.user, netip.MustParseAddr(c.dst))
		if got != c.want {
			t.Errorf("got %q want %q", got, c.want)
		}
		if err := compiles(t, got); err != nil {
			t.Errorf("%q does not compile: %v", got, err)
		}
	}
	if err := compiles(t, RecvFilter); err != nil {
		t.Errorf("RecvFilter does not compile: %v", err)
	}
}

func fixture(t *testing.T) string {
	t.Helper()
	udp := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp", SrcPort: 5, DstPort: 6}.Build(t)
	tcp := testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "tcp", SrcPort: 5, DstPort: 80, TCPSyn: true}.Build(t)
	arp := testutil.Frame{}.Build(t)
	gre := testutil.WrapOuter(t, net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.1"), make([]byte, 20))
	path := filepath.Join(t.TempDir(), "f.pcap")
	testutil.WritePcap(t, path, udp, tcp, arp, gre)
	return path
}

func count(t *testing.T, src Source) int {
	t.Helper()
	n := 0
	for {
		_, _, err := src.ReadPacket()
		if errors.Is(err, io.EOF) {
			return n
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
}

func TestOfflineSource(t *testing.T) {
	path := fixture(t)
	for _, c := range []struct {
		filter string
		want   int
	}{
		{"", 4},
		{"tcp", 1},
		{SendFilter("", netip.MustParseAddr("192.0.2.1")), 3}, // own GRE excluded
		{RecvFilter, 1},
	} {
		src, err := Open(Options{File: path, Filter: c.filter})
		if err != nil {
			t.Fatal(err)
		}
		if err := RequireEthernet(src); err != nil {
			t.Fatal(err)
		}
		if got := count(t, src); got != c.want {
			t.Errorf("filter %q: got %d packets, want %d", c.filter, got, c.want)
		}
		src.Close()
		if _, _, err := src.ReadPacket(); !errors.Is(err, ErrClosed) {
			t.Errorf("after close: %v", err)
		}
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(Options{}); err == nil {
		t.Error("want error for no source")
	}
	if _, err := Open(Options{File: "x", Interface: "y"}); err == nil {
		t.Error("want error for both sources")
	}
	if _, err := Open(Options{File: filepath.Join(t.TempDir(), "missing.pcap")}); err == nil {
		t.Error("want error for missing file")
	}
	if _, err := Open(Options{File: fixture(t), Filter: "not a filter ((("}); err == nil {
		t.Error("want error for bad filter")
	}
}

func TestInterfaces(t *testing.T) {
	ifs, err := Interfaces()
	if err != nil {
		t.Skipf("pcap_findalldevs unavailable: %v", err)
	}
	var lo bool
	for _, i := range ifs {
		lo = lo || i.Loopback
	}
	if !lo {
		t.Errorf("expected a loopback interface in %+v", ifs)
	}
}
