package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"erspan-generator/internal/config"
	"erspan-generator/internal/engine"
	"erspan-generator/internal/receiver"
)

// runHeadless drives a session to completion (EOF or signal) and returns the
// process exit code.
func runHeadless(cfg config.Config, o cliOpts, stdout, stderr io.Writer) int {
	m := engine.NewManager(cfg)
	var events <-chan engine.Event
	if cfg.Mode == config.ModeRecv {
		ch, unsub := m.Subscribe(8192)
		defer unsub()
		events = ch
	}
	if err := m.Start(); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	st := m.Status()
	printInfo(stderr, st)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var tick <-chan time.Time
	if o.statsEvery > 0 {
		t := time.NewTicker(o.statsEvery)
		defer t.Stop()
		tick = t.C
	}
	out := recordPrinter(stdout, cfg.UI.Columns, o.json)
	prev := st
	done := m.Done()
	for {
		select {
		case ev := <-events:
			if ev.Kind == engine.EventRecord {
				out(*ev.Record)
			}
		case <-tick:
			cur := m.Status()
			fmt.Fprintln(stderr, statsLine(prev, cur))
			prev = cur
		case <-ctx.Done():
			ctx = context.Background() // second signal falls through to default handling
			stop()
			_ = m.Stop()
		case <-done:
			for drained := false; !drained; {
				select {
				case ev := <-events:
					if ev.Kind == engine.EventRecord {
						out(*ev.Record)
					}
				default:
					drained = true
				}
			}
			final := m.Status()
			fmt.Fprintln(stderr, "final:", statsLine(engine.Status{}, final))
			if final.Error != "" {
				fmt.Fprintln(stderr, "error:", final.Error)
				return 1
			}
			return 0
		}
	}
}

func printInfo(w io.Writer, st engine.Status) {
	if i := st.SendInfo; i != nil {
		fmt.Fprintf(w, "sending ERSPAN to %s from %s via %s (mtu %d, max inner frame %d bytes)\ncapture filter: %s\n",
			i.Destination, orDash(i.Source), orDash(i.Egress), i.MTU, i.MaxInner, orDash(i.Filter))
	}
	if i := st.RecvInfo; i != nil {
		src := i.Interface
		if i.File != "" {
			src = i.File
		}
		fmt.Fprintf(w, "receiving ERSPAN on %s (filter: %s)\n", src, i.Filter)
		for _, warn := range i.Warnings {
			fmt.Fprintln(w, "warning:", warn)
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// statsLine formats counters; rates are omitted when prev has no stats.
func statsLine(prev, cur engine.Status) string {
	pps, bps := engine.Rates(prev, cur)
	rate := ""
	if prev.Send != nil || prev.Recv != nil {
		rate = fmt.Sprintf(" (%.0f pps, %s)", pps, humanBits(bps))
	}
	if s := cur.Send; s != nil {
		line := fmt.Sprintf("captured=%d sent=%d%s truncated=%d send-errors=%d drops=%d if-drops=%d",
			s.Captured, s.Sent, rate, s.Truncated, s.SendErrors, s.KernelDropped, s.IfDropped)
		if s.LastError != "" {
			line += " last-error=" + s.LastError
		}
		return line
	}
	if r := cur.Recv; r != nil {
		return fmt.Sprintf("received=%d decoded=%d%s filtered=%d non-erspan=%d unsupported=%d decode-errors=%d "+
			"fragments=%d reassembled=%d seq-lost=%d seq-reordered=%d written=%d drops=%d log-dropped=%d",
			r.Received, r.Decoded, rate, r.Filtered, r.NonERSPAN, r.Unsupported, r.DecodeErrors,
			r.Fragments, r.Reassembled, r.SeqLost, r.SeqReordered, r.Written, r.KernelDropped, cur.EventsDropped)
	}
	return "no statistics"
}

func humanBits(bps float64) string {
	for _, u := range []string{"b/s", "kb/s", "Mb/s", "Gb/s"} {
		if bps < 1000 {
			return fmt.Sprintf("%.1f %s", bps, u)
		}
		bps /= 1000
	}
	return fmt.Sprintf("%.1f Tb/s", bps)
}

func recordPrinter(w io.Writer, cols []string, asJSON bool) func(receiver.Record) {
	if asJSON {
		enc := json.NewEncoder(w)
		return func(r receiver.Record) { _ = enc.Encode(r) }
	}
	fmt.Fprintln(w, formatRow(cols, func(c string) string { return receiver.Columns[c].Title }))
	return func(r receiver.Record) { fmt.Fprintln(w, formatRow(cols, r.Field)) }
}

func formatRow(cols []string, val func(string) string) string {
	var b strings.Builder
	for i, c := range cols {
		v := val(c)
		if i == len(cols)-1 {
			b.WriteString(v)
			break
		}
		fmt.Fprintf(&b, "%-*s ", receiver.Columns[c].Width, v)
	}
	return b.String()
}
