package assets

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/macfilter"
	"erspan-generator/internal/refdata"
	"erspan-generator/internal/testutil"
)

var (
	t0      = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hostMAC = mac("00:00:0c:00:00:01") // Cisco OUI
	rtrMAC  = mac("00:00:0c:00:00:fe")
	plcMAC  = mac("00:80:f4:00:00:02")
)

func mac(s string) net.HardwareAddr { m, _ := net.ParseMAC(s); return m }

func inventory(t *testing.T) *Inventory {
	db, err := refdata.Default()
	if err != nil {
		t.Fatal(err)
	}
	return New(db, Config{RouterIPThreshold: 8})
}

// frame is a minimal analysed frame from src to dst.
func frame(at time.Duration, src net.HardwareAddr, srcIP string, dst net.HardwareAddr, dstIP string) *analysis.Packet {
	pk := &analysis.Packet{Time: t0.Add(at), SrcMAC: src, DstMAC: dst, Session: 3, VLAN: 10}
	if srcIP != "" {
		pk.SrcIP = netip.MustParseAddr(srcIP)
	}
	if dstIP != "" {
		pk.DstIP = netip.MustParseAddr(dstIP)
	}
	return pk
}

func hint(macS, ip, sub, field, value, source string, conf int) analysis.Hint {
	return analysis.Hint{Subject: analysis.AssetRef{MAC: macS, IP: ip, Sub: sub}, Field: field, Value: value, Source: source, Confidence: conf}
}

func result(proto string, hs ...analysis.Hint) *analysis.Result {
	return &analysis.Result{Protocol: proto, Confidence: 90, Hints: hs}
}

func find(t *testing.T, as []Asset, key string) *Asset {
	t.Helper()
	for i := range as {
		if as[i].Key == key {
			return &as[i]
		}
	}
	var keys []string
	for _, a := range as {
		keys = append(keys, a.Key)
	}
	t.Fatalf("no asset %q; have %v", key, keys)
	return nil
}

func absent(t *testing.T, as []Asset, key string) {
	t.Helper()
	for _, a := range as {
		if a.Key == key {
			t.Fatalf("unexpected asset %q: %+v", key, a)
		}
	}
}

func TestSightingsAndOUI(t *testing.T) {
	inv := inventory(t)
	inv.Observe(frame(0, hostMAC, "10.0.0.5", rtrMAC, "10.0.0.1"), result("dns"))
	pk := frame(time.Minute, hostMAC, "10.0.0.5", rtrMAC, "10.0.0.1")
	pk.VLAN, pk.Session = 20, 4
	inv.Observe(pk, nil)
	rnd := mac("da:a1:19:00:00:01")
	inv.Observe(frame(0, rnd, "10.0.0.9", hostMAC, "10.0.0.5"), nil)

	as := inv.Snapshot()
	h := find(t, as, hostMAC.String())
	parsertest.Equal(t, "vendor", h.Best("vendor"), "Cisco Systems, Inc")
	parsertest.Equal(t, "ips", h.IPs, []string{"10.0.0.5"})
	parsertest.Equal(t, "protocols", h.Protocols, []string{"dns"})
	parsertest.Equal(t, "vlans", h.VLANs, []uint16{10, 20})
	parsertest.Equal(t, "sessions", h.Sessions, []uint16{3, 4})
	if !h.FirstSeen.Equal(t0) || !h.LastSeen.Equal(t0.Add(time.Minute)) || h.Fields["vendor"][0].Count != 2 {
		t.Errorf("times/count: %+v", h)
	}
	r := find(t, as, rnd.String())
	parsertest.Equal(t, "randomized", r.Best("mac_randomized"), "true")
	parsertest.Equal(t, "no vendor", r.Best("vendor"), "")
	absent(t, as, rtrMAC.String()) // only ever a destination: no sighting, no hints
}

func TestBestValue(t *testing.T) {
	inv := inventory(t)
	s := plcMAC.String()
	inv.Observe(frame(0, plcMAC, "", nil, ""), result("lldp", hint(s, "", "", "model", "M340", "lldp-med.model", 90)))
	inv.Observe(frame(time.Second, plcMAC, "", nil, ""), result("x", hint(s, "", "", "model", "BMX P34", "modbus.43", 90)))
	inv.Observe(frame(2*time.Second, plcMAC, "", nil, ""), result("x", hint(s, "", "", "model", "M340", "modbus.43", 60)))
	inv.Observe(frame(3*time.Second, plcMAC, "", nil, ""), result("x", hint(s, "", "", "model", "guess", "x", 40)))
	a := find(t, inv.Snapshot(), s)
	vs := a.Fields["model"]
	// M340 and BMX P34 tie at 90; M340 was seen last (at 2s, via modbus).
	parsertest.Equal(t, "order", []string{vs[0].Value, vs[1].Value, vs[2].Value}, []string{"M340", "BMX P34", "guess"})
	parsertest.Equal(t, "sources", vs[0].Sources, []string{"lldp-med.model", "modbus.43"})
	if vs[0].Count != 2 || vs[0].Confidence != 90 || !vs[0].FirstSeen.Equal(t0) || !vs[0].LastSeen.Equal(t0.Add(2*time.Second)) {
		t.Errorf("merged value %+v", vs[0])
	}
}

// routed feeds frames from the router MAC carrying n distinct source IPs.
func routed(inv *Inventory, n int) {
	for i := range n {
		inv.Observe(frame(time.Duration(i)*time.Second, rtrMAC, fmt.Sprintf("192.0.2.%d", 10+i), hostMAC, "10.0.0.5"), nil)
	}
}

func TestRouterDetection(t *testing.T) {
	r, server := rtrMAC.String(), "192.0.2.10"
	sni := hint(r, server, "", "hostname", "pacs.remote.example", "tls.sni", 40)

	inv := inventory(t)
	routed(inv, 8) // at the threshold: still an ordinary host
	inv.Observe(frame(time.Minute, hostMAC, "10.0.0.5", rtrMAC, server), result("tls", sni))
	as := inv.Snapshot()
	a := find(t, as, r)
	if a.Router || a.Best("hostname") != "pacs.remote.example" || len(a.IPs) != 8 {
		t.Fatalf("below threshold: %+v", a)
	}

	routed(inv, 9)
	as = inv.Snapshot()
	a = find(t, as, r)
	if !a.Router || a.Best("hostname") != "" || a.Best("vendor") != "Cisco Systems, Inc" || len(a.IPs) != 0 {
		t.Fatalf("router: %+v", a)
	}
	s := find(t, as, "ip:"+server)
	if s.Behind != r || s.Best("hostname") != "pacs.remote.example" || s.Best("vendor") != "" || s.MAC != "" {
		t.Fatalf("server behind router: %+v", s)
	}
}

func TestRouterDetectionByDestination(t *testing.T) {
	inv := inventory(t)
	for i := range 9 { // one-way mirroring: the gateway only ever appears as destination
		inv.Observe(frame(0, hostMAC, "10.0.0.5", rtrMAC, fmt.Sprintf("198.51.100.%d", i+1)), nil)
	}
	inv.Observe(frame(0, rtrMAC, "", nil, ""), nil)
	if a := find(t, inv.Snapshot(), rtrMAC.String()); !a.Router {
		t.Fatalf("%+v", a)
	}
}

func TestIPv6PrivacyAddressesNotARouter(t *testing.T) {
	inv := inventory(t)
	for i := range 20 {
		inv.Observe(frame(0, hostMAC, fmt.Sprintf("2001:db8:1:2::%x", 0x1000+i), nil, ""), nil)
		inv.Observe(frame(0, hostMAC, fmt.Sprintf("fe80::%x", 0x1000+i), nil, ""), nil)
	}
	inv.Observe(frame(0, hostMAC, "10.0.0.5", nil, ""), nil)
	if a := find(t, inv.Snapshot(), hostMAC.String()); a.Router || len(a.IPs) != 41 {
		t.Fatalf("router=%v ips=%d", a.Router, len(a.IPs))
	}
}

func TestBindingsMergeIPAssets(t *testing.T) {
	r := rtrMAC.String()
	inv := inventory(t)
	routed(inv, 9)
	// Hints about routed IPs: one later bound by DHCP, one claimed by the
	// router via ARP, one via a non-L2 binding the router may not make.
	inv.Observe(frame(0, rtrMAC, "192.0.2.10", hostMAC, "10.0.0.5"), result("hl7",
		hint(r, "192.0.2.10", "", "software", "LIS", "hl7.msh-3", 50),
		hint(r, "192.0.2.11", "", "software", "RIS", "hl7.msh-3", 50),
		hint(r, "192.0.2.12", "", "role", "radius-nas", "radius.", 50)))
	inv.Observe(frame(0, plcMAC, "", nil, ""), result("dhcp", hint(plcMAC.String(), "", "", "ip", "192.0.2.10", "dhcp.ack.yiaddr", 90)))
	inv.Observe(frame(0, rtrMAC, "192.0.2.12", nil, ""), result("radius", hint(r, "", "", "ip", "192.0.2.12", "radius.nas-ip-address", 50)))
	inv.Observe(parsertest.Packet(t, testutil.Frame{SrcMAC: rtrMAC}.Build(t)), nil) // ARP from 10.0.0.1
	inv.Observe(frame(0, hostMAC, "10.0.0.5", rtrMAC, "10.0.0.1"), result("dns", hint(r, "10.0.0.1", "", "role", "dns-server", "dns.response", 50)))

	as := inv.Snapshot()
	parsertest.Equal(t, "dhcp-bound", find(t, as, plcMAC.String()).Best("software"), "LIS")
	absent(t, as, "ip:192.0.2.10")
	parsertest.Equal(t, "still routed", find(t, as, "ip:192.0.2.11").Best("software"), "RIS")
	parsertest.Equal(t, "non-L2 binding ignored", find(t, as, "ip:192.0.2.12").Best("role"), "radius-nas")
	rt := find(t, as, r)
	parsertest.Equal(t, "ARP-bound to router", rt.Roles, []string{"dns-server"})
	absent(t, as, "ip:10.0.0.1")
}

func TestAdjacencyMergesRoutedAndIPOnlyObservations(t *testing.T) {
	r, h := rtrMAC.String(), hostMAC.String()
	inv := inventory(t)
	routed(inv, 9)
	inv.Observe(frame(0, hostMAC, "10.9.9.9", nil, ""), nil) // seen directly on its own segment
	inv.Observe(frame(time.Second, rtrMAC, "10.9.9.9", nil, ""), result("dicom",
		hint(r, "10.9.9.9", "", "device_name", "CT01", "dicom.ae-title", 60)))
	inv.Observe(frame(2*time.Second, plcMAC, "10.0.0.20", nil, ""), result("radius",
		hint("", "10.9.9.9", "", "hostname", "ct01.example", "radius.user-name", 50)))
	as := inv.Snapshot()
	a := find(t, as, h)
	if a.Best("device_name") != "CT01" || a.Best("hostname") != "ct01.example" {
		t.Fatalf("%+v", a)
	}
	absent(t, as, "ip:10.9.9.9")
}

func TestModbusFold(t *testing.T) {
	p := plcMAC.String()
	inv := inventory(t)
	inv.Observe(frame(0, plcMAC, "10.0.0.20", nil, ""), result("modbus",
		hint(p, "10.0.0.20", "modbus:1", "vendor", "Schneider Electric", "modbus.43", 80),
		hint(p, "10.0.0.20", "", "role", "modbus-server", "modbus", 50)))
	as := inv.Snapshot()
	a := find(t, as, p)
	if a.Best("vendor") != "Schneider Electric" || len(a.Fields["vendor"]) != 2 { // plus the OUI
		t.Fatalf("lone unit not folded: %+v", a)
	}
	absent(t, as, p+"/modbus:1")

	gw := mac("00:20:4a:00:00:03")
	g := gw.String()
	inv.Observe(frame(0, gw, "10.0.0.30", nil, ""), result("modbus",
		hint(g, "10.0.0.30", "modbus:5", "vendor", "ABB", "modbus.43", 80),
		hint(g, "10.0.0.30", "", "role", "modbus-gateway", "modbus.exception", 60)))
	inv.Observe(frame(0, plcMAC, "10.0.0.20", nil, ""), result("modbus",
		hint(p, "10.0.0.20", "modbus:2", "vendor", "Siemens", "modbus.43", 80)))
	as = inv.Snapshot()
	if s := find(t, as, g+"/modbus:5"); s.Parent != g || s.Best("vendor") != "ABB" {
		t.Fatalf("gateway unit folded: %+v", s)
	}
	find(t, as, p+"/modbus:1")
	if s := find(t, as, p+"/modbus:2"); s.Parent != p || s.Best("vendor") != "Siemens" {
		t.Fatalf("two units: %+v", s)
	}
}

func TestDICOMForwarderDropsDatasetHints(t *testing.T) {
	pacs := mac("00:50:56:00:00:09").String()
	inv := inventory(t)
	inv.Observe(frame(0, mac(pacs), "10.40.0.200", nil, ""), result("dicom",
		hint(pacs, "10.40.0.200", "", "model", "Revolution CT", "dicom.dataset.model", 40),
		hint(pacs, "10.40.0.200", "", "software", "dcm4che", "dicom.impl-class-uid", 60)))
	if a := find(t, inv.Snapshot(), pacs); a.Best("model") != "Revolution CT" {
		t.Fatalf("before: %+v", a)
	}
	inv.Observe(frame(time.Second, mac(pacs), "10.40.0.200", nil, ""), result("dicom",
		hint(pacs, "10.40.0.200", "", "role", "dicom-forwarder", "dicom.dataset", 60)))
	a := find(t, inv.Snapshot(), pacs)
	if a.Best("model") != "" || a.Best("software") != "dcm4che" || len(a.Roles) != 1 || a.Roles[0] != "dicom-forwarder" {
		t.Fatalf("after: %+v", a)
	}
}

func TestInvalidSubjectsAndCap(t *testing.T) {
	db, _ := refdata.Default()
	inv := New(db, Config{RouterIPThreshold: 8, MaxRecords: 4})
	inv.Observe(frame(0, mac("ff:ff:ff:ff:ff:ff"), "0.0.0.0", nil, ""), result("dhcp",
		hint("01:00:5e:00:00:fb", "224.0.0.251", "", "hostname", "x", "mdns", 50),
		hint("", "", "bacnet:1:2", "vendor", "y", "bacnet", 50),
		hint("not-a-mac", "garbage", "", "vendor", "z", "q", 50)))
	if as := inv.Snapshot(); len(as) != 0 {
		t.Fatalf("invalid subjects became assets: %+v", as)
	}
	for i := range 10 {
		inv.Observe(frame(0, mac(fmt.Sprintf("00:00:0c:00:01:%02x", i)), "", nil, ""), nil)
	}
	if n := len(inv.Snapshot()); n != 4 || inv.Dropped() != 6 {
		t.Fatalf("assets %d dropped %d", n, inv.Dropped())
	}
}

func TestConcurrentObserveAndSnapshot(t *testing.T) {
	inv := inventory(t)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 2000 {
			inv.Observe(frame(time.Duration(i), hostMAC, fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), rtrMAC, "10.0.0.1"),
				result("x", hint(hostMAC.String(), "", "", "hostname", fmt.Sprint(i%3), "x", 50)))
		}
	})
	for range 50 {
		inv.Snapshot()
	}
	wg.Wait()
}

func exclusions(t *testing.T, entries ...string) *macfilter.List {
	t.Helper()
	f := &macfilter.File{}
	for _, e := range entries {
		if err := f.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	l, _ := f.List()
	return l
}

func TestExclusions(t *testing.T) {
	p, h := plcMAC.String(), hostMAC.String()
	inv := inventory(t)
	observe := func(at time.Duration) {
		inv.Observe(frame(at, plcMAC, "10.0.0.20", hostMAC, "10.0.0.5"), result("modbus",
			hint(p, "10.0.0.20", "modbus:1", "model", "BMX P34 2020", "modbus.43", 80),
			hint(p, "10.0.0.20", "modbus:2", "model", "BMX P34 2030", "modbus.43", 80),
			hint(p, "", "", "ip", "10.0.0.21", "lldp.mgmt-addr", 90),
			hint(h, "10.0.0.5", "", "role", "modbus-client", "modbus", 50)))
		inv.Observe(frame(at, hostMAC, "10.0.0.5", plcMAC, "10.0.0.20"), nil)
	}
	observe(0)
	find(t, inv.Snapshot(), p+"/modbus:2")

	inv.SetExclusions(exclusions(t, "00:80:f4:*")) // purges what is stored
	as := inv.Snapshot()
	for _, a := range as {
		if strings.HasPrefix(a.Key, p) || a.Key == "ip:10.0.0.20" || a.Key == "ip:10.0.0.21" {
			t.Errorf("excluded device left %q", a.Key)
		}
	}
	parsertest.Equal(t, "other host kept", find(t, as, h).Roles, []string{"modbus-client"})

	observe(time.Second) // and drops new observations
	if n := len(inv.Snapshot()); n != 1 {
		t.Fatalf("after new traffic: %d assets", n)
	}

	inv.SetExclusions(nil) // drop, not hide: nothing comes back until seen again
	if n := len(inv.Snapshot()); n != 1 {
		t.Fatalf("after removing the entry: %d assets", n)
	}
	observe(2 * time.Second)
	find(t, inv.Snapshot(), p+"/modbus:1")
}

func TestExcludedRouterKeepsRoutedDevices(t *testing.T) {
	r, server := rtrMAC.String(), "192.0.2.10"
	inv := inventory(t)
	inv.SetExclusions(exclusions(t, r))
	routed(inv, 9) // first 8: not yet a router, dropped; the 9th makes it one
	inv.Observe(frame(time.Minute, rtrMAC, server, hostMAC, "10.0.0.5"), result("tls",
		hint(r, server, "", "hostname", "pacs.remote.example", "tls.cert.san", 50),
		hint(r, "", "", "model", "ISR4331", "cdp.platform", 90)))
	as := inv.Snapshot()
	absent(t, as, r)
	parsertest.Equal(t, "routed device", find(t, as, "ip:"+server).Best("hostname"), "pacs.remote.example")
	absent(t, as, "ip:192.0.2.11") // seen only before the threshold
	find(t, as, "ip:192.0.2.18")   // the 9th
}
