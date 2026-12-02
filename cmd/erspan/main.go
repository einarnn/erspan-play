// Command erspan captures L2 frames and sends them as Cisco ERSPAN Type II, or
// receives ERSPAN and logs the decapsulated frames.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"erspan-generator/internal/capture"
)

var version = "dev"

const usage = `erspan — Cisco ERSPAN Type II sender and receiver

usage:
  erspan [tui] [-c FILE]   interactive TUI (default)
  erspan send  [flags]     headless: capture and send ERSPAN
  erspan recv  [flags]     headless: receive ERSPAN and log frames
  erspan ifaces [--json]   list capture interfaces
  erspan version

Run 'erspan <command> -h' for command flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "tui"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "send":
		cfg, o, err := parseSend(args, stderr)
		if err != nil {
			return flagErr(err, stderr)
		}
		return runHeadless(cfg, o, stdout, stderr)
	case "recv":
		cfg, o, err := parseRecv(args, stderr)
		if err != nil {
			return flagErr(err, stderr)
		}
		return runHeadless(cfg, o, stdout, stderr)
	case "tui":
		return runTUI(args, stderr)
	case "ifaces":
		return ifaces(args, stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "erspan", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
	return 2
}

func flagErr(err error, stderr io.Writer) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintln(stderr, "error:", err)
	return 2
}

func ifaces(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("ifaces", stderr, "ifaces [--json]")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return flagErr(err, stderr)
	}
	list, err := capture.Interfaces()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tMTU\tSTATE\tADDRESSES")
	for _, i := range list {
		state := "down"
		if i.Up {
			state = "up"
		}
		if i.Loopback {
			state += ",loopback"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", i.Name, i.MTU, state, strings.Join(i.Addresses, " "))
	}
	tw.Flush()
	return 0
}
