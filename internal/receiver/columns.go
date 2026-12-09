package receiver

import (
	"fmt"
	"strings"
)

// Column describes how a Record field is presented in tabular output.
type Column struct {
	Title string
	Width int
	Max   int // a UI may widen the column up to this; 0 = fixed width
}

// Columns holds presentation metadata for every name in config.AllColumns.
var Columns = map[string]Column{
	"time":       {"TIME", 15, 0},
	"outer_src":  {"OUTER SRC", 15, 39},
	"outer_dst":  {"OUTER DST", 15, 39},
	"session_id": {"SESS", 4, 0},
	"seq":        {"SEQ", 10, 0},
	"vlan":       {"VLAN", 4, 0},
	"cos":        {"COS", 3, 0},
	"truncated":  {"T", 1, 0},
	"src_mac":    {"SRC MAC", 17, 0},
	"dst_mac":    {"DST MAC", 17, 0},
	"ethertype":  {"ETYPE", 6, 0},
	"src_ip":     {"SRC IP", 15, 39},
	"src_port":   {"SPORT", 5, 0},
	"dst_ip":     {"DST IP", 15, 39},
	"dst_port":   {"DPORT", 5, 0},
	"protocol":   {"PROTO", 6, 0},
	"tcp_flags":  {"FLAGS", 5, 0},
	"icmp":       {"ICMP", 5, 0},
	"length":     {"LEN", 5, 0},
	"app":        {"APP", 7, 0},
	"info":       {"INFO", 40, 120},
}

// FormatRow lays out cols using their widths; the last column is not padded.
// val returns the cell text for a column (e.g. Record.Field, or a title).
func FormatRow(cols []string, val func(string) string) string { return FormatRowWidths(cols, nil, val) }

// FormatRowWidths is FormatRow with widths[i] for cols[i] (nil: the defaults).
func FormatRowWidths(cols []string, widths []int, val func(string) string) string {
	var b strings.Builder
	for i, c := range cols {
		v := val(c)
		if i == len(cols)-1 {
			b.WriteString(v)
			break
		}
		w := Columns[c].Width
		if widths != nil {
			w = widths[i]
		}
		fmt.Fprintf(&b, "%-*s ", w, v)
	}
	return b.String()
}

// Title returns a column's header text.
func Title(col string) string { return Columns[col].Title }
