package main

import (
	"fmt"
	"io"

	"erspan-generator/internal/engine"
	"erspan-generator/internal/macfilter"
	"erspan-generator/internal/tui"
)

func runTUI(args []string, stderr io.Writer) int {
	cfg, path, err := loadBase(args)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fs := newFlagSet("tui", stderr, "[tui] [-c FILE]")
	strFlag(fs, &path, "YAML config file", "c", "config")
	if err := fs.Parse(args); err != nil {
		return flagErr(err, stderr)
	}
	m := engine.NewManager(cfg)
	m.SetMACExcludeDefault(macfilter.DefaultPath())
	if err := tui.Run(m, cfg, path); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}
