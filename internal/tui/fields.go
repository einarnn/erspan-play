package tui

import (
	"fmt"
	"strconv"

	"erspan-generator/internal/config"
)

type fieldKind int

const (
	kindText fieldKind = iota
	kindInt
	kindBool
	kindEnum
	kindIface
)

// field is one editable config value.
type field struct {
	label   string
	kind    fieldKind
	options []string // kindEnum values, cycled with enter/space
	get     func(*config.Config) string
	set     func(*config.Config, string) error
}

func atoi(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number", s)
	}
	return n, nil
}

func intField(label string, p func(*config.Config) *int) field {
	return field{label: label, kind: kindInt,
		get: func(c *config.Config) string { return strconv.Itoa(*p(c)) },
		set: func(c *config.Config, s string) error {
			n, err := atoi(s)
			if err == nil {
				*p(c) = n
			}
			return err
		}}
}

func textField(label string, p func(*config.Config) *string) field {
	return field{label: label, kind: kindText,
		get: func(c *config.Config) string { return *p(c) },
		set: func(c *config.Config, s string) error { *p(c) = s; return nil }}
}

func ifaceField(p func(*config.Config) *string) field {
	f := textField("Interface", p)
	f.kind = kindIface
	return f
}

// exclusive is a text/iface field that clears its mutually exclusive partner
// (interface vs read file) when set to a non-empty value.
func exclusive(f field, other func(*config.Config) *string) field {
	set := f.set
	f.set = func(c *config.Config, s string) error {
		if s != "" {
			*other(c) = ""
		}
		return set(c, s)
	}
	return f
}

var sendFields = []field{
	exclusive(ifaceField(func(c *config.Config) *string { return &c.Send.Interface }),
		func(c *config.Config) *string { return &c.Send.ReadFile }),
	exclusive(textField("Read file", func(c *config.Config) *string { return &c.Send.ReadFile }),
		func(c *config.Config) *string { return &c.Send.Interface }),
	textField("Destination", func(c *config.Config) *string { return &c.Send.Destination }),
	{label: "Family", kind: kindEnum, options: []string{"", "4", "6"},
		get: func(c *config.Config) string { return c.Send.Family },
		set: func(c *config.Config, s string) error { c.Send.Family = s; return nil }},
	textField("Source", func(c *config.Config) *string { return &c.Send.Source }),
	intField("Session ID", func(c *config.Config) *int { return &c.Send.SessionID }),
	intField("Index", func(c *config.Config) *int { return &c.Send.Index }),
	textField("BPF filter", func(c *config.Config) *string { return &c.Send.Filter }),
	intField("Snaplen", func(c *config.Config) *int { return &c.Send.Snaplen }),
	{label: "Promiscuous", kind: kindBool,
		get: func(c *config.Config) string { return strconv.FormatBool(c.Send.Promiscuous) },
		set: func(c *config.Config, s string) error { c.Send.Promiscuous = s == "true"; return nil }},
	{label: "Oversize", kind: kindEnum, options: []string{string(config.OversizeTruncate), string(config.OversizeFragment)},
		get: func(c *config.Config) string { return string(c.Send.Oversize) },
		set: func(c *config.Config, s string) error { c.Send.Oversize = config.Oversize(s); return nil }},
	intField("MTU", func(c *config.Config) *int { return &c.Send.MTU }),
}

var recvFields = []field{
	exclusive(ifaceField(func(c *config.Config) *string { return &c.Recv.Interface }),
		func(c *config.Config) *string { return &c.Recv.ReadFile }),
	exclusive(textField("Read file", func(c *config.Config) *string { return &c.Recv.ReadFile }),
		func(c *config.Config) *string { return &c.Recv.Interface }),
	intField("Session ID", func(c *config.Config) *int { return &c.Recv.SessionID }),
	textField("From", func(c *config.Config) *string { return &c.Recv.From }),
	textField("Write pcap", func(c *config.Config) *string { return &c.Recv.WriteFile }),
}

// display renders a field value with hints for special values.
func display(f field, c *config.Config) string {
	v := f.get(c)
	switch {
	case f.label == "Family" && v == "":
		return "any"
	case f.label == "MTU" && v == "0":
		return "auto"
	case f.label == "Session ID" && c.Mode == config.ModeRecv && v == "-1":
		return "any"
	case f.kind == kindBool:
		if v == "true" {
			return "[x]"
		}
		return "[ ]"
	}
	return v
}

func next(opts []string, cur string) string {
	for i, o := range opts {
		if o == cur {
			return opts[(i+1)%len(opts)]
		}
	}
	return opts[0]
}
