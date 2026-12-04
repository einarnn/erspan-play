package refdata

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mac(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }

func TestEmbedded(t *testing.T) {
	start := time.Now()
	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded in %v: %v", time.Since(start), db.Sizes())
	sz := db.Sizes()
	if sz["oui"] < 50000 || sz["pen"] < 60000 || sz["bacnet"] < 1500 || sz["dicom_roots"] < 5 {
		t.Fatalf("sizes %v", sz)
	}
	cases := map[string]string{
		db.Vendor(mac("00:00:0c:12:34:56")): "Cisco Systems, Inc",
		db.Enterprise(9):                    "ciscoSystems",
		db.BACnetVendor(5):                  "Johnson Controls, Inc.",
	}
	for uid, want := range map[string]string{
		"1.2.840.113619.6.374":        "GE Healthcare|false",
		"1.2.276.0.7230010.3.0.3.6.6": "OFFIS DCMTK|true",
		"1.3.6.1.4.1.9.1.2":           "ciscoSystems|false",
	} {
		org, tk := db.UIDOrg(uid)
		if got := fmt.Sprintf("%s|%v", org, tk); got != want {
			t.Errorf("UIDOrg(%s) = %s, want %s", uid, got, want)
		}
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
	// MA-S beats MA-L: 00:50:C2 is the IEEE RA block, 0050C2000 is T.L.S. Corp.
	if v := db.Vendor(mac("00:50:c2:00:01:02")); v != "T.L.S. Corp." {
		t.Errorf("MA-S lookup: %q", v)
	}
	for _, m := range []string{"02:00:00:00:00:01", "01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff"} {
		if v := db.Vendor(mac(m)); v != "" {
			t.Errorf("%s should have no vendor, got %q", m, v)
		}
	}
	if !LocallyAdministered(mac("da:a1:19:00:00:01")) || LocallyAdministered(mac("00:00:0c:00:00:01")) {
		t.Error("U/L bit detection")
	}
	for _, uid := range []string{"2.25.1234", "1.2.3.4", "1.2.840.1136199"} { // last: prefix boundary
		if v, _ := db.UIDOrg(uid); v != "" {
			t.Errorf("UIDOrg(%s) = %q", uid, v)
		}
	}
}

func TestOverrideDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileBACnet), []byte("# test\n5\tOverridden Controls\n"), 0o644)
	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if db.BACnetVendor(5) != "Overridden Controls" || db.BACnetVendor(2) != "" {
		t.Fatalf("override not applied: %q", db.BACnetVendor(5))
	}
	if db.Enterprise(9) != "ciscoSystems" {
		t.Fatal("non-overridden tables must still load from the embedded snapshot")
	}
	os.WriteFile(filepath.Join(dir, FilePEN), []byte("notanumber\tx\n"), 0o644)
	if _, err := Load(dir); err == nil {
		t.Fatal("bad key should error")
	}
}
