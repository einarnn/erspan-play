package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func validSend() Config {
	c := Default()
	c.Send.Interface = "eth0"
	c.Send.Destination = "192.0.2.1"
	return c
}

func TestDefaultsValidRecv(t *testing.T) {
	c := Default()
	c.Mode = ModeRecv
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := validSend().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSendValidation(t *testing.T) {
	cases := map[string]struct {
		mut  func(*Send)
		want string // substring; "" = valid
	}{
		"hostname dest":       {func(s *Send) { s.Destination = "collector.example" }, ""},
		"v6 dest":             {func(s *Send) { s.Destination = "2001:db8::1"; s.MTU = 1280 }, ""},
		"no source":           {func(s *Send) { s.Interface = "" }, "one of interface or read_file"},
		"both sources":        {func(s *Send) { s.ReadFile = "x.pcap" }, "mutually exclusive"},
		"no dest":             {func(s *Send) { s.Destination = "" }, "destination is required"},
		"family mismatch":     {func(s *Send) { s.Family = "6" }, "does not match family"},
		"bad family":          {func(s *Send) { s.Family = "5" }, "family must be"},
		"src not ip":          {func(s *Send) { s.Source = "nope" }, "not an IP"},
		"src family mismatch": {func(s *Send) { s.Source = "::1" }, "families differ"},
		"session high":        {func(s *Send) { s.SessionID = 1024 }, "session_id"},
		"session neg":         {func(s *Send) { s.SessionID = -1 }, "session_id"},
		"index high":          {func(s *Send) { s.Index = 1 << 20 }, "index"},
		"snaplen low":         {func(s *Send) { s.Snaplen = 10 }, "snaplen"},
		"oversize":            {func(s *Send) { s.Oversize = "drop" }, "oversize"},
		"mtu low":             {func(s *Send) { s.MTU = 500 }, "mtu"},
		"mtu v6 low":          {func(s *Send) { s.Destination = "2001:db8::1"; s.MTU = 1000 }, "mtu"},
	}
	for name, tc := range cases {
		c := validSend()
		tc.mut(&c.Send)
		err := c.Validate()
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: unexpected error %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want error containing %q", name, err, tc.want)
		}
	}
}

func TestRecvValidation(t *testing.T) {
	c := Default()
	c.Mode = ModeRecv
	c.Recv.Interface, c.Recv.ReadFile = "eth0", "x.pcap"
	c.Recv.SessionID = 2000
	c.Recv.From = "bogus"
	err := c.Validate()
	for _, s := range []string{"mutually exclusive", "session_id", "from"} {
		if err == nil || !strings.Contains(err.Error(), s) {
			t.Errorf("want error containing %q, got %v", s, err)
		}
	}
}

func TestBadModeAndColumn(t *testing.T) {
	c := validSend()
	c.Mode = "bogus"
	c.UI.Columns = []string{"time", "nope"}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "mode") || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("got %v", err)
	}
}

func TestYAMLRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	c := validSend()
	c.Send.Oversize = OversizeFragment
	c.Send.Promiscuous = false
	c.Recv.From = "2001:db8::9"
	c.UI.Columns = []string{"time", "protocol"}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, c)
	}
}

func TestLoadPartialAndEmpty(t *testing.T) {
	dir := t.TempDir()
	partial := filepath.Join(dir, "p.yaml")
	os.WriteFile(partial, []byte("mode: recv\nrecv:\n  interface: lo\n"), 0o644)
	c, err := Load(partial)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != ModeRecv || c.Recv.Interface != "lo" || c.Recv.SessionID != AnySession || c.Send.Snaplen != 65535 {
		t.Fatalf("defaults not preserved: %+v", c)
	}
	empty := filepath.Join(dir, "e.yaml")
	os.WriteFile(empty, nil, 0o644)
	if c, err := Load(empty); err != nil || !reflect.DeepEqual(c, Default()) {
		t.Fatalf("empty: %v %+v", err, c)
	}
}

func TestLoadUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	os.WriteFile(path, []byte("send:\n  destnation: 1.2.3.4\n"), 0o644)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "destnation") {
		t.Fatalf("want unknown-field error, got %v", err)
	}
}

func TestAnalysisValidation(t *testing.T) {
	c := Default()
	c.Mode = ModeRecv
	c.Analysis.TCPIdle = 0
	c.Analysis.MaxFlows = 1
	c.Analysis.RouterIPThreshold = 1
	c.Analysis.Ports = map[string][]int{"dicom": {104, 70000}}
	err := c.Validate()
	for _, want := range []string{"tcp_idle", "max_flows", "router_ip_threshold", "70000"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want error containing %q, got %v", want, err)
		}
	}
	// Send mode ignores the analysis section.
	s := validSend()
	s.Analysis.MaxFlows = 0
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalysisYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.yaml")
	os.WriteFile(path, []byte("analysis:\n  udp_idle: 30s\n  ports:\n    dicom: [104, 4242]\n"), 0o644)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Analysis.UDPIdle.String() != "30s" || len(c.Analysis.Ports["dicom"]) != 2 || !c.Analysis.Enabled || c.Analysis.TCPIdle.String() != "5m0s" {
		t.Fatalf("analysis: %+v", c.Analysis)
	}
}
