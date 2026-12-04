package bacnet

import (
	"encoding/binary"
	"net"

	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/config"
	"erspan-generator/internal/refdata"
	"erspan-generator/internal/testutil"
)

// --- encoders ---

func hdr(num int, ctx bool, n int) []byte {
	b := byte(num << 4)
	if ctx {
		b |= 0x08
	}
	if n <= 4 {
		return []byte{b | byte(n)}
	}
	return []byte{b | 5, byte(n)}
}

func app(num int, data ...byte) []byte { return append(hdr(num, false, len(data)), data...) }
func ctx(num int, data ...byte) []byte { return append(hdr(num, true, len(data)), data...) }
func open(num int) []byte              { return []byte{byte(num<<4) | 0x0e} }
func closeT(num int) []byte            { return []byte{byte(num<<4) | 0x0f} }

func oid(typ int, inst uint32) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(typ)<<22|inst)
}

func str(s string) []byte { return app(appChars, append([]byte{0}, s...)...) }

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func bvlc(fn byte, rest []byte) []byte {
	b := []byte{0x81, fn, 0, 0}
	b = append(b, rest...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

var (
	ctrlMAC   = net.HardwareAddr{0x00, 0x20, 0x4a, 0x00, 0x00, 0x01} // controller
	routerMAC = net.HardwareAddr{0x00, 0x20, 0x4a, 0x00, 0x00, 0xfe}
	wsMAC     = net.HardwareAddr{0x00, 0x50, 0x56, 0x00, 0x00, 0x09} // BMS workstation
)

func udp(t *testing.T, srcMAC, dstMAC net.HardwareAddr, src, dst string, payload []byte) []byte {
	return testutil.Frame{SrcMAC: srcMAC, DstMAC: dstMAC, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), Proto: "udp",
		SrcPort: 47808, DstPort: 47808, Payload: payload}.Build(t)
}

func parser(t *testing.T) *Parser {
	db, err := refdata.Default()
	if err != nil {
		t.Fatal(err)
	}
	return New(db)
}

func iAm(inst uint32, vendor byte) []byte {
	return cat([]byte{0x10, 0x00}, app(appObjectID, oid(objDevice, inst)...), app(appUnsigned, 0x05, 0xc4),
		app(appEnum, 0), app(appUnsigned, vendor))
}

// --- tests ---

func TestIAm(t *testing.T) {
	f := udp(t, ctrlMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, "10.0.1.5", "10.0.1.255",
		bvlc(0x0b, cat([]byte{0x01, 0x20, 0xff, 0xff, 0x00, 0xff}, iAm(1234, 5))))
	res := parsertest.Parse(t, parser(t), f)
	db, _ := refdata.Default()
	jci := db.BACnetVendor(5)
	if jci == "" {
		t.Fatal("vendor 5 missing from refdata")
	}
	parsertest.WantHints(t, res, ctrlMAC.String(), "device_id=bacnet:1234", "vendor="+jci)
	d := res.Detail.(*Detail)
	parsertest.Equal(t, "detail", []any{d.BVLC, d.Object, d.MaxAPDU, d.Segmentation, *d.VendorID},
		[]any{"Original-Broadcast-NPDU", "device:1234", 1476, "both", 5})
	for _, h := range res.Hints {
		if h.Subject.Sub != "" {
			t.Fatalf("global-broadcast DNET must not create a sub-device: %+v", h)
		}
	}
	ts := parsertest.Tshark(t, f, "bvlc.function", "bacapp.unconfirmed_service", "bacapp.instance_number", "bacapp.vendor_identifier")
	parsertest.Equal(t, "tshark", []string{ts["bvlc.function"], ts["bacapp.unconfirmed_service"], ts["bacapp.instance_number"], ts["bacapp.vendor_identifier"]},
		[]string{"0x0b", "0", "1234", "5"})
}

func rpmACK(invoke byte, extra ...[]byte) []byte {
	prop := func(p []byte, val []byte) []byte { return cat(ctx(2, p...), open(4), val, closeT(4)) }
	return cat([]byte{0x30, invoke, svcReadPropertyMultiple},
		ctx(0, oid(objDevice, 5001)...), open(1),
		prop([]byte{propModelName}, str("FEC2611-0")),
		prop([]byte{propFirmwareRevision}, str("10.1.0")),
		prop([]byte{propVendorName}, str("Johnson Controls, Inc.")),
		prop([]byte{propVendorIdentifier}, app(appUnsigned, 5)),
		prop([]byte{0x01, 0x74}, str("SN-0042")), // serial-number (372)
		prop([]byte{propObjectName}, str("AHU-3 FEC")),
		prop([]byte{propLocation}, str("Plant room 2")),
		cat(ctx(2, propDescription), open(5), app(appEnum, 2), app(appEnum, 32), closeT(5)), // error result
		closeT(1),
		cat(extra...))
}

func TestRoutedRPMAck(t *testing.T) {
	pv := cat(ctx(0, oid(0, 1)...), open(1), ctx(2, propPresentValue), open(4), app(appReal, 0x41, 0xac, 0, 0), closeT(4), closeT(1))
	npdu := []byte{0x01, 0x08, 0x00, 0x05, 0x01, 0x0a} // SNET 5, SADR 0x0a
	f := udp(t, routerMAC, wsMAC, "10.0.1.1", "10.0.9.9", bvlc(0x0a, cat(npdu, rpmACK(7, pv))))
	res := parsertest.Parse(t, parser(t), f)
	sub := analysis.AssetRef{MAC: routerMAC.String(), IP: "10.0.1.1", Sub: "bacnet:5:0a"}
	want := map[string]bool{"device_id=bacnet:5001": true, "model=FEC2611-0": true, "firmware_version=10.1.0": true,
		"vendor=Johnson Controls, Inc.": true, "serial=SN-0042": true, "device_name=AHU-3 FEC": true, "location=Plant room 2": true,
		"role=bacnet-server": true}
	routerRole := false
	for _, h := range res.Hints {
		if h.Subject == sub {
			delete(want, h.Field+"="+h.Value)
		}
		if h.Subject.Sub == "" && h.Subject.MAC == routerMAC.String() {
			if h.Field != "role" || h.Value != "bacnet-router" {
				t.Errorf("device identity attributed to the router: %+v", h)
			}
			routerRole = true
		}
	}
	if len(want) != 0 || !routerRole {
		t.Fatalf("missing %v (router role %v); have %v", want, routerRole, parsertest.Hints(res))
	}
	d := res.Detail.(*Detail)
	if d.Properties["description"] != "" || len(d.Values) != 0 || d.SourceNet != "5:0a" {
		t.Fatalf("detail %+v", d)
	}
	if res.Txn == nil || res.Txn.Key != "7|5:0a" || res.Txn.Outcome != "ACK" {
		t.Fatalf("txn %+v", res.Txn)
	}
	ts := parsertest.Tshark(t, f, "bacnet.snet", "bacapp.invoke_id", "bacapp.confirmed_service")
	parsertest.Equal(t, "tshark", []string{ts["bacnet.snet"], ts["bacapp.invoke_id"], ts["bacapp.confirmed_service"]}, []string{"5", "7", "14"})

	// With --values the analog-input present value is kept.
	pk := parsertest.Packet(t, f)
	pk.Opts.Values = true
	res, err := parser(t).Parse(pk)
	if err != nil {
		t.Fatal(err)
	}
	parsertest.Equal(t, "values", res.Detail.(*Detail).Values, []string{"analog-input:1 present-value=21.5"})
}

func TestRoutedReadPropertyTxn(t *testing.T) {
	an, err := analysis.NewAnalyzer([]analysis.Parser{parser(t)}, config.Default().Analysis, analysis.Sinks{})
	if err != nil {
		t.Fatal(err)
	}
	req := udp(t, wsMAC, routerMAC, "10.0.9.9", "10.0.1.1", bvlc(0x0a, cat(
		[]byte{0x01, 0x24, 0x00, 0x05, 0x01, 0x0a, 0xff}, // DNET 5 DADR 0a, expecting reply, hop count
		[]byte{0x00, 0x05, 0x01, svcReadProperty}, ctx(0, oid(objDevice, 5001)...), ctx(1, propModelName))))
	res := an.Process(parsertest.Packet(t, req))
	if res == nil || res.Info != "ReadProperty device:5001 model-name" {
		t.Fatalf("request %+v", res)
	}
	parsertest.WantHints(t, res, wsMAC.String(), "role=bacnet-client")
	ack := udp(t, routerMAC, wsMAC, "10.0.1.1", "10.0.9.9", bvlc(0x0a, cat(
		[]byte{0x01, 0x08, 0x00, 0x05, 0x01, 0x0a},
		[]byte{0x30, 0x01, svcReadProperty}, ctx(0, oid(objDevice, 5001)...), ctx(1, propModelName),
		open(3), str("FEC2611-0"), closeT(3))))
	res = an.Process(parsertest.Packet(t, ack))
	if res == nil || res.Info != `ComplexACK ReadProperty device:5001 model-name="FEC2611-0" from net 5:0a` {
		t.Fatalf("ack %+v", res)
	}
	if s := an.Flows().Snapshot(0); len(s) != 1 || s[0].Matched != 1 || s[0].Summary["ReadProperty"] != 1 || s[0].Summary["ACK"] != 1 {
		t.Fatalf("flow %+v", s)
	}
}

func TestForwardedNPDU(t *testing.T) {
	bbmdMAC := net.HardwareAddr{0x00, 0x20, 0x4a, 0x00, 0x00, 0xbb}
	f := udp(t, bbmdMAC, wsMAC, "10.0.2.1", "10.0.9.9", bvlc(0x04, cat([]byte{10, 0, 1, 5, 0xba, 0xc0}, []byte{0x01, 0x00}, iAm(77, 5))))
	res := parsertest.Parse(t, parser(t), f)
	var dev, bbmd bool
	for _, h := range res.Hints {
		dev = dev || (h.Subject == analysis.AssetRef{IP: "10.0.1.5"} && h.Value == "bacnet:77")
		bbmd = bbmd || (h.Subject.MAC == bbmdMAC.String() && h.Value == "bacnet-bbmd")
	}
	if !dev || !bbmd {
		t.Fatalf("hints %+v", res.Hints)
	}
	ts := parsertest.Tshark(t, f, "bvlc.fwd_ip", "bvlc.fwd_port")
	parsertest.Equal(t, "orig", res.Detail.(*Detail).OrigSource, ts["bvlc.fwd_ip"]+":"+ts["bvlc.fwd_port"])
}

func TestBACnetEthernet(t *testing.T) {
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: ctrlMAC, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeLLC},
		&layers.LLC{DSAP: 0x82, SSAP: 0x82, Control: 3},
		gopacket.Payload(cat([]byte{0x01, 0x00}, iAm(42, 5)))); err != nil {
		t.Fatal(err)
	}
	res := parsertest.Parse(t, parser(t), buf.Bytes())
	parsertest.WantHints(t, res, ctrlMAC.String(), "device_id=bacnet:42")
	ts := parsertest.Tshark(t, buf.Bytes(), "bacapp.instance_number")
	parsertest.Equal(t, "instance", ts["bacapp.instance_number"], "42")
}

func TestRouterAnnouncementAndError(t *testing.T) {
	res := parsertest.Parse(t, parser(t), udp(t, routerMAC, wsMAC, "10.0.1.1", "10.0.1.255",
		bvlc(0x0b, []byte{0x01, 0x80, 0x01, 0x00, 0x05, 0x00, 0x06})))
	parsertest.WantHints(t, res, routerMAC.String(), "role=bacnet-router")
	parsertest.Equal(t, "nets", res.Detail.(*Detail).Networks, []uint16{5, 6})

	res = parsertest.Parse(t, parser(t), udp(t, ctrlMAC, wsMAC, "10.0.1.5", "10.0.9.9",
		bvlc(0x0a, cat([]byte{0x01, 0x00, 0x50, 0x03, svcReadProperty}, app(appEnum, 2), app(appEnum, 32)))))
	if res.Txn == nil || res.Txn.Outcome != "Error:property/unknown-property" {
		t.Fatalf("txn %+v", res.Txn)
	}
}

func TestTruncatedAndGarbage(t *testing.T) {
	full := udp(t, routerMAC, wsMAC, "10.0.1.1", "10.0.9.9", bvlc(0x0a, cat([]byte{0x01, 0x00}, rpmACK(9))))
	pk := parsertest.Packet(t, full)
	pk.Payload, pk.Truncated = pk.Payload[:len(pk.Payload)-30], true
	res, err := parser(t).Parse(pk)
	if err != nil || !res.Partial {
		t.Fatalf("truncated: %v %+v", err, res)
	}
	parsertest.WantHints(t, res, "", "model=FEC2611-0") // early properties survive
	for _, b := range [][]byte{[]byte("hello world"), {0x81, 0x0a, 0x00, 0x04}, {0x81, 0x0a, 0x00, 0x08, 0x02, 0x00, 0x10, 0x08}} {
		pk := parsertest.Packet(t, udp(t, ctrlMAC, wsMAC, "10.0.1.5", "10.0.9.9", b))
		if parser(t).Sniff(pk) >= 50 {
			t.Errorf("%x sniffed", b)
		}
		if _, err := parser(t).Parse(pk); err == nil {
			t.Errorf("%x parsed", b)
		}
	}
}
