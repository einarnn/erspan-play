// Command refdata-gen converts the published registries into the compact
// tables embedded by internal/refdata. Only identifiers and organisation names
// are kept: contact names, e-mail and postal addresses in the sources are
// dropped.
//
//	go run ./tools/refdata-gen -ieee DIR -pen FILE -bacnet FILE -out internal/refdata/data
//
// DIR holds the IEEE oui.csv, mam.csv, oui36.csv and iab.csv files.
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"flag"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func main() {
	ieee := flag.String("ieee", "", "directory with IEEE oui.csv, mam.csv, oui36.csv, iab.csv")
	pen := flag.String("pen", "", "IANA enterprise-numbers.txt")
	bacnet := flag.String("bacnet", "", "ASHRAE assigned vendor IDs HTML page")
	out := flag.String("out", "internal/refdata/data", "output directory")
	flag.Parse()
	if *ieee == "" || *pen == "" || *bacnet == "" {
		flag.Usage()
		os.Exit(2)
	}
	must(writeTable(filepath.Join(*out, "oui.tsv.gz"), must1(readIEEE(*ieee))))
	must(writeTable(filepath.Join(*out, "pen.tsv.gz"), must1(readPEN(*pen))))
	must(writeTable(filepath.Join(*out, "bacnet.tsv.gz"), must1(readBACnet(*bacnet))))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "refdata-gen:", err)
		os.Exit(1)
	}
}

func must1[T any](v T, err error) T { must(err); return v }

// clean collapses whitespace and strips characters that would break the TSV.
func clean(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(s)), " ")
}

func readIEEE(dir string) (map[string]string, error) {
	m := map[string]string{}
	for _, name := range []string{"oui.csv", "mam.csv", "oui36.csv", "iab.csv"} {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		r := csv.NewReader(f)
		r.FieldsPerRecord = -1
		recs, err := r.ReadAll()
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, rec := range recs[1:] { // header
			if len(rec) < 3 {
				continue
			}
			prefix, org := strings.ToUpper(strings.TrimSpace(rec[1])), clean(rec[2])
			if _, err := strconv.ParseUint(prefix, 16, 64); err != nil || org == "" || strings.EqualFold(org, "Private") {
				continue
			}
			if len(prefix) != 6 && len(prefix) != 7 && len(prefix) != 9 {
				continue
			}
			m[prefix] = org
		}
	}
	if len(m) < 30000 {
		return nil, fmt.Errorf("IEEE: only %d prefixes parsed; format changed?", len(m))
	}
	return m, nil
}

// readPEN parses "N\n  Organization\n    Contact\n      Email" blocks.
func readPEN(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	num := ""
	for sc.Scan() {
		line := sc.Text()
		if _, err := strconv.ParseUint(line, 10, 32); err == nil {
			num = line
			continue
		}
		if num != "" && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
			// A few legacy entries have the contact's name and e-mail glued
			// onto the organisation line; they can't be split reliably, so
			// they are dropped rather than embedding personal data.
			if org := clean(line); org != "" && org != "---none---" && !emailRE.MatchString(org) {
				m[num] = org
			}
			num = ""
		}
	}
	if len(m) < 50000 {
		return nil, fmt.Errorf("PEN: only %d entries parsed; format changed?", len(m))
	}
	return m, sc.Err()
}

var (
	emailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+[&@][A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	rowRE   = regexp.MustCompile(`(?s)<tr[^>]*>(.*?)</tr>`)
	cellRE  = regexp.MustCompile(`(?s)<td[^>]*>(.*?)</td>`)
	tagRE   = regexp.MustCompile(`<[^>]+>`)
)

func readBACnet(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, row := range rowRE.FindAllStringSubmatch(string(b), -1) {
		cells := cellRE.FindAllStringSubmatch(row[1], -1)
		if len(cells) < 2 {
			continue
		}
		id := strings.TrimSpace(tagRE.ReplaceAllString(cells[0][1], ""))
		org := clean(html.UnescapeString(tagRE.ReplaceAllString(cells[1][1], " ")))
		if _, err := strconv.ParseUint(id, 10, 32); err == nil && org != "" {
			m[id] = org
		}
	}
	if len(m) < 1000 {
		return nil, fmt.Errorf("BACnet: only %d vendors parsed; page layout changed?", len(m))
	}
	return m, nil
}

// writeTable writes "key\tvalue" lines sorted by key, gzip-compressed with a
// zero timestamp so regenerating identical data yields identical bytes.
func writeTable(path string, m map[string]string) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	w := bufio.NewWriter(zw)
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\n", k, m[k])
	}
	for _, step := range []func() error{w.Flush, zw.Close, f.Close} {
		if err := step(); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "%s: %d entries\n", path, len(m))
	return nil
}
