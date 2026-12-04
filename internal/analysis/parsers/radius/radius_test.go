package radius

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"erspan-generator/internal/analysis"
	"erspan-generator/internal/analysis/parsertest"
	"erspan-generator/internal/config"
	"erspan-generator/internal/testutil"
)

type attr struct {
	t byte
	v []byte
}

func s(t byte, v string) attr { return attr{t, []byte(v)} }

func u32(t byte, n uint32) attr { return attr{t, binary.BigEndian.AppendUint32(nil, n)} }

func vsa(vendor uint32, sub byte, v []byte) attr {
	b := binary.BigEndian.AppendUint32(nil, vendor)
	return attr{26, append(append(b, sub, byte(2+len(v))), v...)}
}

func avp(kv string, raw ...byte) attr { return vsa(9, 1, append([]byte(kv), raw...)) }

func msg(code, id byte, as ...attr) []byte {
	b := append([]byte{code, id, 0, 0}, make([]byte, 16)...)
	for _, a := range as {
		b = append(append(b, a.t, byte(2+len(a.v))), a.v...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

var (
	nasMAC    = net.HardwareAddr{0x00, 0x1e, 0xbd, 0x00, 0x00, 0x01}
	serverMAC = net.HardwareAddr{0x00, 0x50, 0x56, 0x00, 0x00, 0x02}
)

func toServer(t *testing.T, sport, dport uint16, payload []byte) []byte {
	return testutil.Frame{SrcMAC: nasMAC, DstMAC: serverMAC, SrcIP: net.ParseIP("10.1.1.2"), DstIP: net.ParseIP("10.0.0.10"),
		Proto: "udp", SrcPort: sport, DstPort: dport, Payload: payload}.Build(t)
}

func toNAS(t *testing.T, sport, dport uint16, payload []byte) []byte {
	return testutil.Frame{SrcMAC: serverMAC, DstMAC: nasMAC, SrcIP: net.ParseIP("10.0.0.10"), DstIP: net.ParseIP("10.1.1.2"),
		Proto: "udp", SrcPort: sport, DstPort: dport, Payload: payload}.Build(t)
}

const endpoint = "3c:22:fb:01:02:03"

func accessRequest(user string) []byte {
	eap := append([]byte{2, 7, 0, byte(5 + len(user)), 1}, user...)
	cdp := append([]byte{0, 6, 0, 23}, "Cisco IP Phone 8865"...)
	lldp := append([]byte{5 << 1, 15}, "SEP3C22FB010203"...)
	dhcp := append([]byte{0, 60, 0, 19}, "Cisco Systems, Inc."...)
	return msg(1, 42,
		s(1, user),
		s(2, "SECRET-PASSWORD!"), // User-Password: must never surface
		u32(4, 0x0a010102),
		s(30, "00-11-22-33-44-55:CorpWiFi"),
		s(31, "3C-22-FB-01-02-03"),
		s(32, "wlc1.corp.example"),
		u32(61, 19),
		attr{79, eap},
		avp("audit-session-id=0A0B0C0D0000001234"),
		avp("cdp-tlv=", cdp...),
		avp("lldp-tlv=", lldp...),
		avp("dhcp-option=", dhcp...),
		avp("dhcp-option=", 55, 4, 1, 3, 6, 15),
		vsa(311, 16, []byte("MPPE-KEY-MATERIAL")),
	)
}

func TestAccessRequest(t *testing.T) {
	f := toServer(t, 50000, 1812, accessRequest("jdoe@corp.example"))
	res := parsertest.Parse(t, New(), f)
	parsertest.WantHints(t, res, endpoint, "model=Cisco IP Phone 8865", "hostname=SEP3C22FB010203",
		"software=Cisco Systems, Inc.", "fingerprint=dhcp55:1,3,6,15")
	parsertest.WantHints(t, res, nasMAC.String(), "role=radius-nas", "device_name=wlc1.corp.example", "ip=10.1.1.2")
	parsertest.WantHints(t, res, serverMAC.String(), "role=radius-server")
	parsertest.NoHint(t, res, "user") // --pii off
	d := res.Detail.(*Detail)
	if d.UserName != "" || strings.Contains(res.Info, "jdoe") {
		t.Fatalf("user name shown without --pii: %q / %q", d.UserName, res.Info)
	}
	parsertest.Equal(t, "eap", d.EAP, "Response/Identity")
	parsertest.Equal(t, "ssid", d.SSID, "CorpWiFi")
	parsertest.Equal(t, "port type", d.NASPortType, "Wireless-802.11")
	parsertest.Equal(t, "avpairs", d.AVPairs, []string{"audit-session-id=0A0B0C0D0000001234"})
	if res.Txn == nil || !res.Txn.Request || res.Txn.Key != "42" {
		t.Fatalf("txn %+v", res.Txn)
	}
	js, _ := json.Marshal(res)
	for _, secret := range []string{"SECRET", "MPPE"} {
		if strings.Contains(string(js)+res.Info, secret) {
			t.Fatalf("%s leaked: %s", secret, js)
		}
	}
	ts := parsertest.Tshark(t, f, "radius.code", "radius.id", "radius.Calling_Station_Id", "radius.NAS_Identifier",
		"radius.NAS_IP_Address", "eap.identity")
	parsertest.Equal(t, "code", ts["radius.code"], "1")
	parsertest.Equal(t, "id", d.ID, ts["radius.id"])
	parsertest.Equal(t, "station", d.CallingStationID, ts["radius.Calling_Station_Id"])
	parsertest.Equal(t, "nas id", d.NASIdentifier, ts["radius.NAS_Identifier"])
	parsertest.Equal(t, "nas ip", d.NASIP, ts["radius.NAS_IP_Address"])
	parsertest.Equal(t, "eap identity", ts["eap.identity"], "jdoe@corp.example")
}

func TestUserNameWithPII(t *testing.T) {
	pk := parsertest.Packet(t, toServer(t, 50000, 1812, accessRequest("jdoe@corp.example")))
	pk.Opts.PII = true
	res, err := New().Parse(pk)
	if err != nil {
		t.Fatal(err)
	}
	parsertest.WantHints(t, res, endpoint, "user=jdoe@corp.example")
	parsertest.Equal(t, "user", res.Detail.(*Detail).UserName, "jdoe@corp.example")
}

func TestMachineAuthAndMAB(t *testing.T) {
	res := parsertest.Parse(t, New(), toServer(t, 50000, 1812, accessRequest("host/LAPTOP-01.corp.example")))
	parsertest.WantHints(t, res, endpoint, "hostname=LAPTOP-01.corp.example")
	// MAB: the user name is the MAC; with no Calling-Station-Id it is the subject.
	res = parsertest.Parse(t, New(), toServer(t, 50000, 1812, msg(1, 1, s(1, "3c22fb010203"), avp("device-platform=Axis P3245-LV"))))
	parsertest.WantHints(t, res, endpoint, "model=Axis P3245-LV")
	parsertest.Equal(t, "user", res.Detail.(*Detail).UserName, "3c22fb010203")
}

func TestAcceptAttributedViaFlow(t *testing.T) {
	an, err := analysis.NewAnalyzer([]analysis.Parser{New()}, config.Default().Analysis, analysis.Sinks{})
	if err != nil {
		t.Fatal(err)
	}
	an.Process(parsertest.Packet(t, toServer(t, 50000, 1812, accessRequest("x@y"))))
	accept := msg(2, 42, attr{81, append([]byte{1}, "100"...)}, u32(64, 13), u32(8, 0x0a090042), attr{79, []byte{3, 7, 0, 4}})
	f := toNAS(t, 1812, 50000, accept)
	res := an.Process(parsertest.Packet(t, f))
	parsertest.WantHints(t, res, endpoint, "vlan=100", "ip=10.9.0.66")
	parsertest.WantHints(t, res, serverMAC.String(), "role=radius-server")
	parsertest.WantHints(t, res, nasMAC.String(), "role=radius-nas")
	if res.Txn == nil || res.Txn.Outcome != "Access-Accept" || res.Detail.(*Detail).EAP != "Success" {
		t.Fatalf("%+v %+v", res.Txn, res.Detail)
	}
	snap := an.Flows().Snapshot(0)
	if len(snap) != 1 || snap[0].Matched != 1 || snap[0].Summary["Access-Accept"] != 1 {
		t.Fatalf("%+v", snap)
	}
	ts := parsertest.Tshark(t, f, "radius.Tunnel_Private_Group_Id", "radius.Framed-IP-Address")
	parsertest.Equal(t, "vlan", ts["radius.Tunnel_Private_Group_Id"], "100")
	parsertest.Equal(t, "framed ip", ts["radius.Framed-IP-Address"], "10.9.0.66")
}

func TestCoAFromServer(t *testing.T) {
	res := parsertest.Parse(t, New(), toNAS(t, 50001, 3799, msg(43, 9, s(31, "3c:22:fb:01:02:03"))))
	parsertest.WantHints(t, res, nasMAC.String(), "role=radius-nas")
	parsertest.WantHints(t, res, serverMAC.String(), "role=radius-server")
}

func TestTruncatedAndMalformed(t *testing.T) {
	full := accessRequest("x@y")
	pk := parsertest.Packet(t, toServer(t, 50000, 1812, full))
	pk.Payload, pk.Truncated = pk.Payload[:60], true
	if New().Sniff(pk) < 50 {
		t.Fatal("truncated RADIUS should still sniff")
	}
	if _, err := New().Parse(pk); err != nil {
		t.Fatalf("truncated: %v", err)
	}
	bad := append([]byte(nil), full...)
	bad[21] = 200 // first attribute length overruns the message
	pk = parsertest.Packet(t, toServer(t, 50000, 1812, bad))
	if New().Sniff(pk) != 0 {
		t.Fatal("malformed should not sniff")
	}
	if _, err := New().Parse(pk); err == nil {
		t.Fatal("malformed should not parse")
	}
}

func TestNormMAC(t *testing.T) {
	for _, in := range []string{"3C-22-FB-01-02-03", "3c22.fb01.0203", "3c22fb010203", "3c:22:fb:01:02:03"} {
		if m, ok := normMAC(in); !ok || m != endpoint {
			t.Errorf("%s -> %q %v", in, m, ok)
		}
	}
	for _, in := range []string{"", "+15551234567", "3c22fb01020", "zz22fb010203"} {
		if _, ok := normMAC(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}
