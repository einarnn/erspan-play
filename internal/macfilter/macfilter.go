// Package macfilter is the MAC exclusion list: a standalone text file of
// MAC address prefixes whose devices are left out of the asset inventory.
//
// One entry per line: a full MAC (00:80:f4:00:00:02) or one to six octets
// followed by :* (ba:be:*). Case is ignored and '-' may separate octets.
// '#' starts a comment.
package macfilter

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// Seed is the content of a new exclusion file.
const Seed = `# erspan MAC exclusion list: devices whose MAC matches an entry are left out
# of the asset inventory (their packets and flows are still decoded).
# One entry per line: a full MAC (00:80:f4:00:00:02) or octets followed by :*
# (ba:be:*). '#' starts a comment.
ba:be:*
`

// ParseEntry validates an entry and returns its canonical form: lower case,
// ':'-separated, "ba:be:*" for a prefix.
func ParseEntry(s string) (string, error) {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ":"))
	octets, prefix := strings.CutSuffix(s, ":*")
	if s == "*" || octets == "" {
		return "", fmt.Errorf("%q: give at least one octet (a lone * would exclude everything)", s)
	}
	parts := strings.Split(octets, ":")
	switch {
	case prefix && len(parts) > 6, !prefix && len(parts) != 6:
		return "", fmt.Errorf("%q: want a full MAC (6 octets) or octets followed by :* (e.g. ba:be:*)", s)
	}
	for _, p := range parts {
		if _, err := strconv.ParseUint(p, 16, 8); err != nil || len(p) != 2 {
			return "", fmt.Errorf("%q: %q is not a two-digit hex octet", s, p)
		}
	}
	if prefix && len(parts) < 6 {
		return octets + ":*", nil
	}
	return octets, nil
}

// List matches MACs against parsed entries. The nil List matches nothing.
type List struct{ prefixes []string }

// Match reports whether mac, in canonical form (net.HardwareAddr.String()),
// is excluded.
func (l *List) Match(mac string) bool {
	if l == nil || mac == "" {
		return false
	}
	for _, p := range l.prefixes {
		if strings.HasPrefix(mac, p) {
			return true
		}
	}
	return false
}

// Len is the number of entries.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.prefixes)
}

// File is the exclusion file, kept line by line so that edits preserve
// comments and order.
type File struct {
	Path   string
	Exists bool // false: not written yet; the content is the seed
	lines  []string
}

// Open reads the exclusion file. A missing file yields the seed (call Save
// to create it).
func Open(path string) (*File, error) {
	f := &File{Path: path}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		b = []byte(Seed)
	case err != nil:
		return nil, err
	default:
		f.Exists = true
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		f.lines = append(f.lines, sc.Text())
	}
	return f, sc.Err()
}

// entry splits a line into its entry text and its comment ("" if none).
func entry(line string) (text, comment string) {
	text, comment, _ = strings.Cut(line, "#")
	if strings.Contains(line, "#") {
		comment = "#" + comment
	}
	return strings.TrimSpace(text), comment
}

// index returns the line numbers holding entries.
func (f *File) index() []int {
	var ix []int
	for i, l := range f.lines {
		if t, _ := entry(l); t != "" {
			ix = append(ix, i)
		}
	}
	return ix
}

// Entries returns the entries as written.
func (f *File) Entries() []string {
	var es []string
	for _, i := range f.index() {
		t, _ := entry(f.lines[i])
		es = append(es, t)
	}
	return es
}

// List parses the entries. Invalid ones are skipped and reported as
// "line N: …" warnings.
func (f *File) List() (*List, []string) {
	l := &List{}
	var warns []string
	for _, i := range f.index() {
		t, _ := entry(f.lines[i])
		c, err := ParseEntry(t)
		if err != nil {
			warns = append(warns, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		l.prefixes = append(l.prefixes, strings.TrimSuffix(c, "*"))
	}
	return l, warns
}

func (f *File) has(c string, except int) bool {
	for i, e := range f.Entries() {
		if p, err := ParseEntry(e); err == nil && p == c && i != except {
			return true
		}
	}
	return false
}

// Add appends an entry in canonical form.
func (f *File) Add(s string) error {
	c, err := ParseEntry(s)
	if err != nil {
		return err
	}
	if f.has(c, -1) {
		return fmt.Errorf("%s is already listed", c)
	}
	f.lines = append(f.lines, c)
	return nil
}

// Replace sets entry i (as numbered by Entries), keeping the line's comment.
func (f *File) Replace(i int, s string) error {
	ix := f.index()
	if i < 0 || i >= len(ix) {
		return fmt.Errorf("no entry %d", i)
	}
	c, err := ParseEntry(s)
	if err != nil {
		return err
	}
	if f.has(c, i) {
		return fmt.Errorf("%s is already listed", c)
	}
	if _, comment := entry(f.lines[ix[i]]); comment != "" {
		c += " " + comment
	}
	f.lines[ix[i]] = c
	return nil
}

// Delete removes entry i (as numbered by Entries) and its line.
func (f *File) Delete(i int) error {
	ix := f.index()
	if i < 0 || i >= len(ix) {
		return fmt.Errorf("no entry %d", i)
	}
	f.lines = slices.Delete(f.lines, ix[i], ix[i]+1)
	return nil
}

// Save writes the file atomically, creating its directory. Under sudo the
// directories it creates and the file belong to the invoking user.
func (f *File) Save() error {
	dir := filepath.Dir(f.Path)
	var created []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil || d == filepath.Dir(d) {
			break
		}
		created = append(created, d)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mac-exclude-*")
	if err != nil {
		return err
	}
	_, err = tmp.WriteString(strings.Join(f.lines, "\n") + "\n")
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o644)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), f.Path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	f.Exists = true
	chownToSudoUser(append(created, f.Path)...)
	return nil
}

// DefaultPath is <user config dir>/erspan/mac-exclude.txt. Under sudo it is
// the invoking user's config dir, not root's.
func DefaultPath() string {
	dir, err := os.UserConfigDir()
	if u := sudoUser(); u != nil {
		dir, err = filepath.Join(u.HomeDir, ".config"), nil
		if runtime.GOOS == "darwin" {
			dir = filepath.Join(u.HomeDir, "Library", "Application Support")
		}
	}
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "erspan", "mac-exclude.txt")
}

func sudoUser() *user.User {
	if os.Geteuid() != 0 || os.Getenv("SUDO_USER") == "" {
		return nil
	}
	u, err := user.Lookup(os.Getenv("SUDO_USER"))
	if err != nil {
		return nil
	}
	return u
}

func chownToSudoUser(paths ...string) {
	u := sudoUser()
	if u == nil {
		return
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return
	}
	for _, p := range paths {
		_ = os.Chown(p, uid, gid)
	}
}
