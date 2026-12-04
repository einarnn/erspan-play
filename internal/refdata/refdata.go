// Package refdata provides identifier-to-organisation lookups from public
// registries: IEEE OUI (MAC vendors), IANA private enterprise numbers,
// ASHRAE BACnet vendor IDs, and a curated DICOM UID-root list. Snapshots are
// embedded; a directory of newer tables can override them (see Load).
package refdata

import (
	"bufio"
	"compress/gzip"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

//go:embed data/oui.tsv.gz data/pen.tsv.gz data/bacnet.tsv.gz data/dicom-roots.tsv
var embedded embed.FS

// Table file names; an override directory may hold any of them, plain or
// gzip-compressed (.gz).
const (
	FileOUI        = "oui.tsv"
	FilePEN        = "pen.tsv"
	FileBACnet     = "bacnet.tsv"
	FileDICOMRoots = "dicom-roots.tsv"
)

type DB struct {
	oui        map[string]string // upper-case hex prefix (6, 7 or 9 digits)
	pen        map[uint32]string
	bacnet     map[uint32]string
	dicomRoots map[string]string
}

var (
	defaultOnce sync.Once
	defaultDB   *DB
	defaultErr  error
)

// Default returns the embedded tables, loaded once.
func Default() (*DB, error) {
	defaultOnce.Do(func() { defaultDB, defaultErr = Load("") })
	return defaultDB, defaultErr
}

// Load reads the embedded tables, replacing any for which dir ("" = none)
// contains an override file.
func Load(dir string) (*DB, error) {
	db := &DB{}
	var err error
	if db.oui, err = loadTable(dir, FileOUI, strings.ToUpper); err != nil {
		return nil, err
	}
	if db.dicomRoots, err = loadTable(dir, FileDICOMRoots, strings.TrimSpace); err != nil {
		return nil, err
	}
	for _, t := range []struct {
		name string
		dst  *map[uint32]string
	}{{FilePEN, &db.pen}, {FileBACnet, &db.bacnet}} {
		m, err := loadTable(dir, t.name, strings.TrimSpace)
		if err != nil {
			return nil, err
		}
		*t.dst = make(map[uint32]string, len(m))
		for k, v := range m {
			n, err := strconv.ParseUint(k, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("refdata %s: bad key %q", t.name, k)
			}
			(*t.dst)[uint32(n)] = v
		}
	}
	return db, nil
}

func open(dir, name string) (io.ReadCloser, string, error) {
	if dir != "" {
		for _, n := range []string{name, name + ".gz"} {
			p := filepath.Join(dir, n)
			if f, err := os.Open(p); err == nil {
				return f, p, nil
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, p, err
			}
		}
	}
	for _, n := range []string{"data/" + name + ".gz", "data/" + name} {
		if f, err := embedded.Open(n); err == nil {
			return f, n, nil
		}
	}
	return nil, name, fmt.Errorf("refdata: no table %s", name)
}

func loadTable(dir, name string, key func(string) string) (map[string]string, error) {
	f, src, err := open(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(src, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("refdata %s: %w", src, err)
		}
		defer zr.Close()
		r = zr
	}
	m := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "\t")
		if !ok {
			return nil, fmt.Errorf("refdata %s: malformed line %q", src, line)
		}
		m[key(k)] = strings.TrimSpace(v)
	}
	return m, sc.Err()
}

// LocallyAdministered reports whether the MAC's U/L bit is set (randomised or
// assigned locally): such MACs carry no vendor information.
func LocallyAdministered(mac net.HardwareAddr) bool { return len(mac) > 0 && mac[0]&0x02 != 0 }

// Multicast reports whether the MAC is a group address.
func Multicast(mac net.HardwareAddr) bool { return len(mac) > 0 && mac[0]&0x01 != 0 }

// Vendor returns the organisation registered for the MAC's prefix, preferring
// the most specific assignment (MA-S/IAB 36-bit, then MA-M 28-bit, then
// MA-L 24-bit). Locally administered and multicast MACs return "".
func (db *DB) Vendor(mac net.HardwareAddr) string {
	if len(mac) < 6 || LocallyAdministered(mac) || Multicast(mac) {
		return ""
	}
	hex := strings.ToUpper(fmt.Sprintf("%x", []byte(mac[:5])))
	for _, n := range []int{9, 7, 6} {
		if v, ok := db.oui[hex[:n]]; ok {
			return v
		}
	}
	return ""
}

// Enterprise returns the IANA PEN organisation.
func (db *DB) Enterprise(pen uint32) string { return db.pen[pen] }

// BACnetVendor returns the ASHRAE-registered BACnet vendor name.
func (db *DB) BACnetVendor(id uint32) string { return db.bacnet[id] }

// UIDOrg maps a DICOM UID (e.g. an Implementation Class UID) to the
// organisation owning its root: longest curated prefix, else the IANA PEN for
// 1.3.6.1.4.1.<n> roots. UUID-derived (2.25.*) and unknown roots return "".
func (db *DB) UIDOrg(uid string) (org string, toolkit bool) {
	best, val := 0, ""
	for root, o := range db.dicomRoots {
		if len(root) > best && (uid == root || strings.HasPrefix(uid, root+".")) {
			best, val = len(root), o
		}
	}
	if val != "" {
		org, kind, _ := strings.Cut(val, "\t")
		return strings.TrimSpace(org), strings.TrimSpace(kind) == "toolkit"
	}
	if rest, ok := strings.CutPrefix(uid, "1.3.6.1.4.1."); ok {
		num, _, _ := strings.Cut(rest, ".")
		if n, err := strconv.ParseUint(num, 10, 32); err == nil {
			return db.pen[uint32(n)], false
		}
	}
	return "", false
}

// Sizes reports table entry counts.
func (db *DB) Sizes() map[string]int {
	return map[string]int{"oui": len(db.oui), "pen": len(db.pen), "bacnet": len(db.bacnet), "dicom_roots": len(db.dicomRoots)}
}
