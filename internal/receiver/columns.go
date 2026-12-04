package receiver

import (
	"fmt"
	"strings"
)

// Column describes how a Record field is presented in tabular output.
type Column struct {
	Title string
	Width int
}

// Columns holds presentation metadata for every name in config.AllColumns.
var Columns = map[string]Column{
	"time":       {"TIME", 15},
	"outer_src":  {"OUTER SRC", 15},
	"outer_dst":  {"OUTER DST", 15},
	"session_id": {"SESS", 4},
	"seq":        {"SEQ", 10},
	"vlan":       {"VLAN", 4},
	"cos":        {"COS", 3},
	"truncated":  {"T", 1},
	"src_mac":    {"SRC MAC", 17},
	"dst_mac":    {"DST MAC", 17},
	"ethertype":  {"ETYPE", 6},
	"src_ip":     {"SRC IP", 15},
	"src_port":   {"SPORT", 5},
	"dst_ip":     {"DST IP", 15},
	"dst_port":   {"DPORT", 5},
	"protocol":   {"PROTO", 6},
	"tcp_flags":  {"FLAGS", 5},
	"icmp":       {"ICMP", 5},
	"length":     {"LEN", 5},
	"app":        {"APP", 7},
	"info":       {"INFO", 40},
}

// FormatRow lays out cols using their widths; the last column is not padded.
// val returns the cell text for a column (e.g. Record.Field, or a title).
func FormatRow(cols []string, val func(string) string) string {
	var b strings.Builder
	for i, c := range cols {
		v := val(c)
		if i == len(cols)-1 {
			b.WriteString(v)
			break
		}
		fmt.Fprintf(&b, "%-*s ", Columns[c].Width, v)
	}
	return b.String()
}

// Title returns a column's header text.
func Title(col string) string { return Columns[col].Title }
