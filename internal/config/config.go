// Package config defines the tool's configuration, its defaults, validation
// and YAML persistence. It is shared by every front-end (CLI, TUI, web).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	"erspan-generator/internal/erspan"
)

type Mode string

const (
	ModeSend Mode = "send"
	ModeRecv Mode = "recv"
)

type Oversize string

const (
	OversizeTruncate Oversize = "truncate"
	OversizeFragment Oversize = "fragment"
)

// AnySession is the Recv.SessionID value meaning "no session filter".
const AnySession = -1

type Send struct {
	Interface   string   `yaml:"interface" json:"interface"`
	ReadFile    string   `yaml:"read_file" json:"read_file"`
	Destination string   `yaml:"destination" json:"destination"`
	Family      string   `yaml:"family" json:"family"` // "", "4" or "6"
	Source      string   `yaml:"source" json:"source"`
	SessionID   int      `yaml:"session_id" json:"session_id"`
	Index       int      `yaml:"index" json:"index"`
	Filter      string   `yaml:"filter" json:"filter"`
	Snaplen     int      `yaml:"snaplen" json:"snaplen"`
	Promiscuous bool     `yaml:"promiscuous" json:"promiscuous"`
	Oversize    Oversize `yaml:"oversize" json:"oversize"`
	MTU         int      `yaml:"mtu" json:"mtu"` // 0 = discover
}

type Recv struct {
	Interface string `yaml:"interface" json:"interface"`
	ReadFile  string `yaml:"read_file" json:"read_file"`
	SessionID int    `yaml:"session_id" json:"session_id"` // AnySession = any
	From      string `yaml:"from" json:"from"`
	WriteFile string `yaml:"write_file" json:"write_file"`
}

// Analysis configures protocol analysis in receive mode (SPECIFICATION §9).
type Analysis struct {
	Enabled           bool             `yaml:"enabled" json:"enabled"`
	Sniff             bool             `yaml:"sniff" json:"sniff"`
	PII               bool             `yaml:"pii" json:"pii"`
	Values            bool             `yaml:"values" json:"values"`
	Ports             map[string][]int `yaml:"ports,omitempty" json:"ports,omitempty"` // per-protocol port override
	TCPIdle           time.Duration    `yaml:"tcp_idle" json:"tcp_idle"`
	UDPIdle           time.Duration    `yaml:"udp_idle" json:"udp_idle"`
	ActiveTimeout     time.Duration    `yaml:"active_timeout" json:"active_timeout"`
	MaxFlows          int              `yaml:"max_flows" json:"max_flows"`
	RouterIPThreshold int              `yaml:"router_ip_threshold" json:"router_ip_threshold"`
	RefdataDir        string           `yaml:"refdata_dir" json:"refdata_dir"`
	MACExcludeFile    string           `yaml:"mac_exclude_file,omitempty" json:"mac_exclude_file,omitempty"` // "" = the front-end's default
}

type UI struct {
	Columns []string `yaml:"columns" json:"columns"`
}

type Config struct {
	Mode     Mode     `yaml:"mode" json:"mode"`
	Send     Send     `yaml:"send" json:"send"`
	Recv     Recv     `yaml:"recv" json:"recv"`
	Analysis Analysis `yaml:"analysis" json:"analysis"`
	UI       UI       `yaml:"ui" json:"ui"`
}

// AllColumns lists every packet-log column, in display order.
var AllColumns = []string{
	"time", "outer_src", "outer_dst", "session_id", "seq", "vlan", "cos", "truncated",
	"src_mac", "dst_mac", "ethertype", "src_ip", "src_port", "dst_ip", "dst_port",
	"protocol", "tcp_flags", "icmp", "length", "app", "info",
}

// DefaultColumns is the initial packet-log column selection.
var DefaultColumns = []string{
	"time", "session_id", "src_mac", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "length", "app", "info",
}

const (
	MinSnaplen = 64
	MaxSnaplen = 262144
	MinMTU     = 576
	MinMTU6    = 1280
	MaxMTU     = 65535
)

func Default() Config {
	return Config{
		Mode: ModeSend,
		Send: Send{SessionID: 1, Snaplen: 65535, Promiscuous: true, Oversize: OversizeTruncate},
		Recv: Recv{SessionID: AnySession},
		Analysis: Analysis{
			Enabled: true, Sniff: true, TCPIdle: 5 * time.Minute, UDPIdle: time.Minute,
			ActiveTimeout: time.Minute, MaxFlows: 100000, RouterIPThreshold: 8,
		},
		UI: UI{Columns: slices.Clone(DefaultColumns)},
	}
}

// Validate checks the section for the active mode and the UI section.
func (c Config) Validate() error {
	var err error
	switch c.Mode {
	case ModeSend:
		err = c.Send.Validate()
	case ModeRecv:
		err = errors.Join(c.Recv.Validate(), c.Analysis.Validate())
	default:
		err = fmt.Errorf("mode must be %q or %q, got %q", ModeSend, ModeRecv, c.Mode)
	}
	return errors.Join(err, c.UI.Validate())
}

func (s Send) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	switch {
	case s.Interface == "" && s.ReadFile == "":
		add("send: one of interface or read_file is required")
	case s.Interface != "" && s.ReadFile != "":
		add("send: interface and read_file are mutually exclusive")
	}
	if s.Family != "" && s.Family != "4" && s.Family != "6" {
		add("send: family must be empty, \"4\" or \"6\"")
	}
	var dst netip.Addr
	if s.Destination == "" {
		add("send: destination is required")
	} else if a, err := netip.ParseAddr(s.Destination); err == nil {
		dst = a.Unmap()
		if (s.Family == "4" && !dst.Is4()) || (s.Family == "6" && !dst.Is6()) {
			add("send: destination %s does not match family %s", s.Destination, s.Family)
		}
	}
	if s.Source != "" {
		src, err := netip.ParseAddr(s.Source)
		switch {
		case err != nil:
			add("send: source %q is not an IP address", s.Source)
		case dst.IsValid() && src.Unmap().Is4() != dst.Is4():
			add("send: source and destination address families differ")
		}
	}
	if s.SessionID < 0 || s.SessionID > erspan.MaxSessionID {
		add("send: session_id must be 0-%d", erspan.MaxSessionID)
	}
	if s.Index < 0 || s.Index > erspan.MaxIndex {
		add("send: index must be 0-%d", erspan.MaxIndex)
	}
	if s.Snaplen < MinSnaplen || s.Snaplen > MaxSnaplen {
		add("send: snaplen must be %d-%d", MinSnaplen, MaxSnaplen)
	}
	if s.Oversize != OversizeTruncate && s.Oversize != OversizeFragment {
		add("send: oversize must be %q or %q", OversizeTruncate, OversizeFragment)
	}
	minMTU := MinMTU
	if dst.Is6() || s.Family == "6" {
		minMTU = MinMTU6
	}
	if s.MTU != 0 && (s.MTU < minMTU || s.MTU > MaxMTU) {
		add("send: mtu must be 0 (discover) or %d-%d", minMTU, MaxMTU)
	}
	return errors.Join(errs...)
}

func (r Recv) Validate() error {
	var errs []error
	if r.Interface != "" && r.ReadFile != "" {
		errs = append(errs, errors.New("recv: interface and read_file are mutually exclusive"))
	}
	if r.SessionID < AnySession || r.SessionID > erspan.MaxSessionID {
		errs = append(errs, fmt.Errorf("recv: session_id must be %d (any) or 0-%d", AnySession, erspan.MaxSessionID))
	}
	if r.From != "" {
		if _, err := netip.ParseAddr(r.From); err != nil {
			errs = append(errs, fmt.Errorf("recv: from %q is not an IP address", r.From))
		}
	}
	return errors.Join(errs...)
}

func (a Analysis) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	for name, d := range map[string]time.Duration{"tcp_idle": a.TCPIdle, "udp_idle": a.UDPIdle, "active_timeout": a.ActiveTimeout} {
		if d < time.Second {
			add("analysis: %s must be at least 1s", name)
		}
	}
	if a.MaxFlows < 100 {
		add("analysis: max_flows must be at least 100")
	}
	if a.RouterIPThreshold < 2 {
		add("analysis: router_ip_threshold must be at least 2")
	}
	for name, ports := range a.Ports {
		for _, p := range ports {
			if p < 1 || p > 65535 {
				add("analysis: port %d for %s out of range", p, name)
			}
		}
	}
	return errors.Join(errs...)
}

func (u UI) Validate() error {
	for _, c := range u.Columns {
		if !slices.Contains(AllColumns, c) {
			return fmt.Errorf("ui: unknown column %q", c)
		}
	}
	return nil
}

// Load reads a YAML file over the defaults. Unknown keys are an error.
func Load(path string) (Config, error) {
	c := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) { // empty file = defaults
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Save writes c as YAML to path.
func Save(path string, c Config) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
