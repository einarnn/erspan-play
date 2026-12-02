package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"time"

	"erspan-generator/internal/config"
)

// cliOpts are headless-only options that do not live in the config file.
type cliOpts struct {
	statsEvery time.Duration
	json       bool
	configPath string
}

// configArg finds -c/--config in args without fully parsing them, so the
// file can be loaded before flags (which override it) are applied.
func configArg(args []string) string {
	for i, a := range args {
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || (name != "c" && name != "config") {
			continue
		}
		if hasVal {
			return val
		}
		if i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func loadBase(args []string) (config.Config, string, error) {
	path := configArg(args)
	if path == "" {
		return config.Default(), "", nil
	}
	c, err := config.Load(path)
	return c, path, err
}

func newFlagSet(name string, out io.Writer, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprintf(out, "usage: erspan %s\n\nflags (override values from --config):\n", usage)
		printFlags(out, fs)
	}
	return fs
}

// printFlags prints flags with aliases (same target variable) grouped, e.g.
// "-i, --interface".
func printFlags(out io.Writer, fs *flag.FlagSet) {
	type entry struct {
		names []string
		f     *flag.Flag
	}
	var order []uintptr
	groups := map[uintptr]*entry{}
	fs.VisitAll(func(f *flag.Flag) {
		k := reflect.ValueOf(f.Value).Pointer()
		if e, ok := groups[k]; ok {
			e.names = append(e.names, f.Name)
			return
		}
		groups[k] = &entry{names: []string{f.Name}, f: f}
		order = append(order, k)
	})
	for _, k := range order {
		e := groups[k]
		slices.SortFunc(e.names, func(a, b string) int { return len(a) - len(b) })
		var names []string
		for _, n := range e.names {
			if len(n) == 1 {
				names = append(names, "-"+n)
			} else {
				names = append(names, "--"+n)
			}
		}
		typ, usage := flag.UnquoteUsage(e.f)
		line := "  " + strings.Join(names, ", ")
		if typ != "" {
			line += " " + typ
		}
		if d := e.f.DefValue; d != "" && d != "false" && d != "0" && d != "0s" {
			usage += fmt.Sprintf(" (default %q)", d)
		}
		fmt.Fprintf(out, "%-28s %s\n", line, usage)
	}
}

func strFlag(fs *flag.FlagSet, p *string, usage string, names ...string) {
	for _, n := range names {
		fs.StringVar(p, n, *p, usage)
	}
}

func intFlag(fs *flag.FlagSet, p *int, usage string, names ...string) {
	for _, n := range names {
		fs.IntVar(p, n, *p, usage)
	}
}

func common(fs *flag.FlagSet, o *cliOpts) {
	strFlag(fs, &o.configPath, "YAML config file", "c", "config")
	fs.DurationVar(&o.statsEvery, "stats-interval", 5*time.Second, "print statistics to stderr this often (0 = only at exit)")
}

func parseSend(args []string, out io.Writer) (config.Config, cliOpts, error) {
	c, path, err := loadBase(args)
	if err != nil {
		return c, cliOpts{}, err
	}
	o := cliOpts{configPath: path}
	s := &c.Send
	fs := newFlagSet("send", out, "send [flags]")
	common(fs, &o)
	strFlag(fs, &s.Interface, "capture interface", "i", "interface")
	strFlag(fs, &s.ReadFile, "replay frames from a pcap/pcapng file instead of capturing", "r", "read")
	strFlag(fs, &s.Destination, "ERSPAN destination (IPv4/IPv6 address or hostname)", "d", "dest")
	strFlag(fs, &s.Source, "tunnel source address (default: chosen by routing)", "source")
	v4 := fs.Bool("4", false, "resolve destination as IPv4 only")
	v6 := fs.Bool("6", false, "resolve destination as IPv6 only")
	intFlag(fs, &s.SessionID, "ERSPAN session ID (0-1023)", "session-id")
	intFlag(fs, &s.Index, "ERSPAN port index (0-1048575)", "index")
	strFlag(fs, &s.Filter, "BPF capture filter", "f", "filter")
	intFlag(fs, &s.Snaplen, "capture snaplen", "snaplen")
	fs.BoolVar(&s.Promiscuous, "promisc", s.Promiscuous, "promiscuous mode (--promisc=false to disable)")
	oversize := string(s.Oversize)
	strFlag(fs, &oversize, "oversized frames: truncate (set T bit) or fragment (outer IP fragmentation)", "oversize")
	intFlag(fs, &s.MTU, "egress MTU (0 = discover from route)", "mtu")
	if err := fs.Parse(args); err != nil {
		return c, o, err
	}
	if fs.NArg() > 0 {
		return c, o, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	switch {
	case *v4 && *v6:
		return c, o, errors.New("-4 and -6 are mutually exclusive")
	case *v4:
		s.Family = "4"
	case *v6:
		s.Family = "6"
	}
	s.Oversize = config.Oversize(oversize)
	c.Mode = config.ModeSend
	return c, o, nil
}

func parseRecv(args []string, out io.Writer) (config.Config, cliOpts, error) {
	c, path, err := loadBase(args)
	if err != nil {
		return c, cliOpts{}, err
	}
	o := cliOpts{configPath: path}
	r := &c.Recv
	fs := newFlagSet("recv", out, "recv [flags]")
	common(fs, &o)
	strFlag(fs, &r.Interface, "capture interface (default: 'any' on Linux; required on macOS)", "i", "interface")
	strFlag(fs, &r.ReadFile, "decode ERSPAN from a pcap/pcapng file instead of capturing", "r", "read")
	intFlag(fs, &r.SessionID, "only accept this ERSPAN session ID (-1 = any)", "session-id")
	strFlag(fs, &r.From, "only accept ERSPAN from this outer source address", "from")
	strFlag(fs, &r.WriteFile, "write decapsulated frames to this pcap file", "w", "write")
	fs.BoolVar(&o.json, "json", false, "print records as JSON lines")
	cols := strings.Join(c.UI.Columns, ",")
	strFlag(fs, &cols, "comma-separated columns for text output: "+strings.Join(config.AllColumns, ","), "columns")
	if err := fs.Parse(args); err != nil {
		return c, o, err
	}
	if fs.NArg() > 0 {
		return c, o, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	c.UI.Columns = strings.Split(cols, ",")
	c.Mode = config.ModeRecv
	return c, o, nil
}
