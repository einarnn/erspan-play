package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/assets"
	"erspan-generator/internal/engine"
	"erspan-generator/internal/receiver"
)

// JSON lines carry a kind so packets, flows and assets can share stdout.
type packetLine struct {
	Kind string `json:"kind"`
	receiver.Record
}

type flowLine struct {
	Kind string `json:"kind"`
	analysis.FlowRecord
}

type assetLine struct {
	Kind string `json:"kind"`
	assets.Asset
}

// recvOutput renders a receive session's events: packets and flows to
// stdout as selected by --output and --app, every flow to --flows, and the
// inventory at exit to stdout and/or --assets.
type recvOutput struct {
	o      cliOpts
	w      io.Writer
	enc    *json.Encoder // stdout, with --json
	packet func(receiver.Record)

	flowsFile *os.File
	flowsBuf  *bufio.Writer
	flowsEnc  *json.Encoder
}

func newRecvOutput(w io.Writer, cols []string, o cliOpts) (*recvOutput, error) {
	p := &recvOutput{o: o, w: w}
	if o.json {
		p.enc = json.NewEncoder(w)
		p.packet = func(r receiver.Record) { _ = p.enc.Encode(packetLine{"packet", r}) }
	} else if o.output["packets"] {
		fmt.Fprintln(w, receiver.FormatRow(cols, receiver.Title))
		p.packet = func(r receiver.Record) { fmt.Fprintln(w, receiver.FormatRow(cols, r.Field)) }
	}
	if o.flowsFile != "" {
		f, err := os.Create(o.flowsFile)
		if err != nil {
			return nil, err
		}
		p.flowsFile, p.flowsBuf = f, bufio.NewWriter(f)
		p.flowsEnc = json.NewEncoder(p.flowsBuf)
	}
	return p, nil
}

func (p *recvOutput) wanted(app string) bool { return p.o.apps == nil || p.o.apps[app] }

func (p *recvOutput) event(ev engine.Event) {
	switch ev.Kind {
	case engine.EventRecord:
		app := ""
		if ev.Record.App != nil {
			app = ev.Record.App.Protocol
		}
		if p.o.output["packets"] && p.wanted(app) {
			p.packet(*ev.Record)
		}
	case engine.EventFlow:
		f := *ev.Flow
		if p.flowsEnc != nil {
			_ = p.flowsEnc.Encode(f)
		}
		if p.o.output["flows"] && p.wanted(f.App) {
			if p.enc != nil {
				_ = p.enc.Encode(flowLine{"flow", f})
			} else {
				fmt.Fprintln(p.w, flowText(f))
			}
		}
	}
}

// finish writes the inventory and closes the flows file.
func (p *recvOutput) finish(m *engine.Manager) error {
	var errs []error
	if p.o.output["assets"] || p.o.assetsFile != "" {
		as := m.Assets()
		if as == nil {
			as = []assets.Asset{}
		}
		if p.o.output["assets"] {
			if p.enc != nil {
				for _, a := range as {
					_ = p.enc.Encode(assetLine{"asset", a})
				}
			} else {
				assetTable(p.w, as)
			}
		}
		if p.o.assetsFile != "" {
			b, err := json.MarshalIndent(as, "", "  ")
			if err == nil {
				err = os.WriteFile(p.o.assetsFile, append(b, '\n'), 0o644)
			}
			errs = append(errs, err)
		}
	}
	if p.flowsFile != nil {
		errs = append(errs, p.flowsBuf.Flush(), p.flowsFile.Close())
	}
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func flowText(f analysis.FlowRecord) string {
	s := fmt.Sprintf("FLOW %s %s %s > %s app=%s pkts=%d/%d bytes=%d/%d dur=%s", f.Event, f.Transport, f.Client, f.Server,
		orDash(f.App), f.ClientPkts, f.ServerPkts, f.ClientBytes, f.ServerBytes, f.Last.Sub(f.First).Round(time.Millisecond))
	if f.Reason != "" {
		s += " reason=" + f.Reason
	}
	if f.Matched+f.Unanswered+f.Orphans > 0 {
		s += fmt.Sprintf(" txn=%d/%d/%d rtt=%s", f.Matched, f.Unanswered, f.Orphans, f.RTTAvg)
	}
	if top := topTags(f.Summary, 3); top != "" {
		s += " " + top
	}
	return s
}

// topTags renders the n most frequent summary entries as "k:n,k:n".
func topTags(m map[string]int, n int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var parts []string
	for _, k := range keys[:min(n, len(keys))] {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}

func assetTable(w io.Writer, as []assets.Asset) {
	if len(as) == 0 {
		fmt.Fprintln(w, "no assets")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ASSET\tVENDOR\tMODEL\tNAME\tIPS\tROLES\tPROTOCOLS")
	for _, a := range as {
		name := a.Best("hostname")
		if name == "" {
			name = a.Best("device_name")
		}
		ips := strings.Join(a.IPs[:min(2, len(a.IPs))], ",")
		if len(a.IPs) > 2 {
			ips += fmt.Sprintf(",+%d", len(a.IPs)-2)
		}
		key := a.Key
		if a.Router {
			key += " (router)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", key, cell(a.Best("vendor")), cell(a.Best("model")), cell(name),
			orDash(ips), cell(strings.Join(a.Roles, ",")), orDash(strings.Join(a.Protocols, ",")))
	}
	_ = tw.Flush()
}

// cell keeps table columns readable: "-" for empty, long values cut.
func cell(s string) string {
	if r := []rune(s); len(r) > 40 {
		return string(r[:39]) + "…"
	}
	return orDash(s)
}
