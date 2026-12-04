package dhcp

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

var (
	clientMAC = net.HardwareAddr{0x3c, 0x22, 0xfb, 0x01, 0x02, 0x03}
	relayMAC  = net.HardwareAddr{0x00, 0x00, 0x0c, 0x9f, 0xf0, 0x01}
)

func parser(t *testing.T) *Parser {
	db, err := refdata.Default()
	if err != nil {
		t.Fatal(err)
	}
	return New(db)
}

func v4(t *testing.T, srcMAC net.HardwareAddr, src, dst string, sport, dport uint16, m *layers.DHCPv4) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	return testutil.Frame{SrcMAC: srcMAC, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), Proto: "udp",
		SrcPort: sport, DstPort: dport, Payload: buf.Bytes()}.Build(t)
}

func opt(t layers.DHCPOpt, data ...byte) layers.DHCPOption {
	return layers.NewDHCPOption(t, data)
}

func discover(t *testing.T) []byte {
	pen := binary.BigEndian.AppendUint32(nil, 311)                          // Microsoft
	return v4(t, relayMAC, "10.9.0.1", "10.0.0.53", 67, 67, &layers.DHCPv4{ // relayed
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0xdeadbeef,
		ClientHWAddr: clientMAC, RelayAgentIP: net.IPv4(10, 9, 0, 1).To4(),
		Options: layers.DHCPOptions{
			opt(layers.DHCPOptMessageType, byte(layers.DHCPMsgTypeDiscover)),
			opt(layers.DHCPOptHostname, []byte("DESKTOP-ABC123")...),
			opt(81, append([]byte{0x04, 0, 0}, "\x0eDESKTOP-ABC123\x04corp\x07example\x00"...)...),
			opt(layers.DHCPOptClassID, []byte("MSFT 5.0")...),
			opt(layers.DHCPOptParamsRequest, 1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252),
			opt(124, append(pen, 0)...),
		},
	})
}

func TestDHCPv4Discover(t *testing.T) {
	f := discover(t)
	res := parsertest.Parse(t, parser(t), f)
	mac := clientMAC.String()
	parsertest.WantHints(t, res, mac, "hostname=DESKTOP-ABC123", "hostname=DESKTOP-ABC123.corp.example",
		"software=MSFT 5.0", "fingerprint=dhcp55:1,3,6,15,31,33,43,44,46,47,119,121,249,252",
		"vendor=Microsoft")
	for _, h := range res.Hints {
		if h.Subject.MAC != mac {
			t.Errorf("hint about the relay, not the client: %+v", h)
		}
	}
	d := res.Detail.(*Detail)
	if res.Txn == nil || !res.Txn.Request || !res.Txn.Global || res.Tags[0] != "DISCOVER" {
		t.Fatalf("txn %+v tags %v", res.Txn, res.Tags)
	}
	ts := parsertest.Tshark(t, f, "dhcp.id", "dhcp.hw.mac_addr", "dhcp.option.hostname", "dhcp.option.vendor_class_id",
		"dhcp.option.request_list_item", "dhcp.fqdn.name", "dhcp.option.vi_class.enterprise")
	parsertest.Equal(t, "xid", d.Xid, ts["dhcp.id"])
	parsertest.Equal(t, "chaddr", d.ClientMAC, ts["dhcp.hw.mac_addr"])
	parsertest.Equal(t, "hostname", d.Hostname, ts["dhcp.option.hostname"])
	parsertest.Equal(t, "vendor class", d.VendorClass, ts["dhcp.option.vendor_class_id"])
	parsertest.Equal(t, "prl", d.ParamList, ts["dhcp.option.request_list_item"])
	parsertest.Equal(t, "fqdn", d.FQDN, ts["dhcp.fqdn.name"])
	parsertest.Equal(t, "enterprise", d.Enterprise, ts["dhcp.option.vi_class.enterprise"])
}

func ack(t *testing.T) []byte {
	return v4(t, relayMAC, "10.0.0.53", "10.9.0.1", 67, 67, &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 0xdeadbeef,
		ClientHWAddr: clientMAC, YourClientIP: net.IPv4(10, 9, 0, 77).To4(), RelayAgentIP: net.IPv4(10, 9, 0, 1).To4(),
		Options: layers.DHCPOptions{
			opt(layers.DHCPOptMessageType, byte(layers.DHCPMsgTypeAck)),
			opt(layers.DHCPOptServerID, 10, 0, 0, 53),
			opt(layers.DHCPOptHostname, []byte("assigned-by-server")...),
		},
	})
}

func TestDHCPv4Ack(t *testing.T) {
	res := parsertest.Parse(t, parser(t), ack(t))
	parsertest.WantHints(t, res, clientMAC.String(), "ip=10.9.0.77")
	parsertest.NoHint(t, res, "hostname") // server-sent options are not client identity
	found := false
	for _, h := range res.Hints {
		found = found || (h.Subject.IP == "10.0.0.53" && h.Field == "role" && h.Value == "dhcp-server")
	}
	if !found {
		t.Errorf("server role missing: %v", parsertest.Hints(res))
	}
	if res.Txn == nil || res.Txn.Request || res.Txn.Outcome != "ACK" {
		t.Fatalf("txn %+v", res.Txn)
	}
}

func TestDHCPv4TxnMatchesAcrossFlows(t *testing.T) {
	var ends []analysis.FlowRecord
	an, err := analysis.NewAnalyzer([]analysis.Parser{parser(t)}, config.Default().Analysis,
		analysis.Sinks{Flow: func(r analysis.FlowRecord) { ends = append(ends, r) }})
	if err != nil {
		t.Fatal(err)
	}
	an.Process(parsertest.Packet(t, discover(t)))
	an.Process(parsertest.Packet(t, ack(t))) // reverse direction of the same 67<->67 flow here
	an.Close()
	if len(ends) != 1 || ends[0].Matched != 1 || ends[0].Summary["ACK"] != 1 || ends[0].Summary["DISCOVER"] != 1 {
		t.Fatalf("%+v", ends)
	}
}

// v6msg builds a DHCPv6 message: type, xid, options as code/data pairs.
func v6msg(typ byte, xid uint32, opts ...any) []byte {
	b := []byte{typ, byte(xid >> 16), byte(xid >> 8), byte(xid)}
	if typ >= 12 {
		b = b[:2] // hop count follows type; link/peer addresses are passed as an option-less prefix
	}
	for i := 0; i < len(opts); i += 2 {
		data := opts[i+1].([]byte)
		b = binary.BigEndian.AppendUint16(b, uint16(opts[i].(int)))
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		b = append(b, data...)
	}
	return b
}

var duidLLT = append([]byte{0, 1, 0, 1, 0x2a, 0xbc, 0xde, 0xf0}, clientMAC...)

func v6frame(t *testing.T, src, dst string, sport, dport uint16, payload []byte) []byte {
	return testutil.Frame{SrcMAC: clientMAC, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), Proto: "udp",
		SrcPort: sport, DstPort: dport, Payload: payload}.Build(t)
}

func solicit() []byte {
	vc := binary.BigEndian.AppendUint32(nil, 311)
	vc = append(vc, 0, 8)
	vc = append(vc, "MSFT 5.0"...)
	return v6msg(1, 0x123456,
		1, duidLLT,
		6, []byte{0, 17, 0, 23, 0, 24, 0, 39},
		16, vc,
		39, append([]byte{0}, "\x07laptop1\x04corp\x07example\x00"...),
		3, make([]byte, 12),
	)
}

func TestDHCPv6Solicit(t *testing.T) {
	f := v6frame(t, "fe80::1", "ff02::1:2", 546, 547, solicit())
	res := parsertest.Parse(t, parser(t), f)
	parsertest.WantHints(t, res, clientMAC.String(), "hostname=laptop1.corp.example", "software=MSFT 5.0",
		"fingerprint=dhcp6oro:17,23,24,39", "vendor=Microsoft")
	d := res.Detail.(*Detail)
	ts := parsertest.Tshark(t, f, "dhcpv6.xid", "dhcpv6.duidllt.link_layer_addr", "dhcpv6.requested_option_code",
		"dhcpv6.vendorclass.enterprise", "dhcpv6.vendorclass.data")
	parsertest.Equal(t, "xid", d.Xid, ts["dhcpv6.xid"])
	parsertest.Equal(t, "duid mac", d.ClientMAC, ts["dhcpv6.duidllt.link_layer_addr"])
	parsertest.Equal(t, "oro", d.ParamList, ts["dhcpv6.requested_option_code"])
	parsertest.Equal(t, "enterprise", d.Enterprise, ts["dhcpv6.vendorclass.enterprise"])
	parsertest.Equal(t, "vendor data", d.VendorClass, ts["dhcpv6.vendorclass.data"])
}

func TestDHCPv6RelayedReply(t *testing.T) {
	iaaddr := append(net.ParseIP("2001:db8::77").To16(), make([]byte, 8)...)
	ia := append(make([]byte, 12), binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, 5), uint16(len(iaaddr)))...)
	ia = append(ia, iaaddr...)
	reply := v6msg(7, 0x654321, 1, duidLLT, 2, []byte{0, 3, 0, 1, 1, 2, 3, 4, 5, 6}, 3, ia)
	relay := append([]byte{13, 0}, append(net.ParseIP("2001:db8::1").To16(), net.ParseIP("fe80::1").To16()...)...)
	relay = append(relay, v6msg(0, 0, 9, reply)[4:]...)
	f := v6frame(t, "2001:db8:ff::53", "2001:db8::1", 547, 547, relay)
	res := parsertest.Parse(t, parser(t), f)
	parsertest.WantHints(t, res, clientMAC.String(), "ip=2001:db8::77")
	if res.Detail.(*Detail).MsgType != "Reply" || res.Txn == nil || res.Txn.Outcome != "REPLY" {
		t.Fatalf("%+v %+v", res.Detail, res.Txn)
	}
	ts := parsertest.Tshark(t, f, "dhcpv6.iaaddr.ip")
	parsertest.Equal(t, "iaaddr", res.Detail.(*Detail).YourIP, ts["dhcpv6.iaaddr.ip"])
}

func TestNotDHCP(t *testing.T) {
	pk := parsertest.Packet(t, testutil.Frame{SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("10.0.0.2"), Proto: "udp",
		SrcPort: 40000, DstPort: 67, PayloadLen: 300}.Build(t))
	if New(nil).Sniff(pk) != 0 {
		t.Fatal("sniff")
	}
	if _, err := New(nil).Parse(pk); err == nil {
		t.Fatal("garbage on port 67 must not parse")
	}
}
