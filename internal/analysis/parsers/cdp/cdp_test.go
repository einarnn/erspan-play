package cdp

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis/parsertest"
)

var swMAC = net.HardwareAddr{0x00, 0x1e, 0xbd, 0xaa, 0xbb, 0xcc}

func tlv(typ uint16, v ...byte) []byte {
	h := make([]byte, 4)
	binary.BigEndian.PutUint16(h, typ)
	binary.BigEndian.PutUint16(h[2:], uint16(4+len(v)))
	return append(h, v...)
}

func str(typ uint16, s string) []byte { return tlv(typ, []byte(s)...) }

func frame(t *testing.T, tlvs ...[]byte) []byte {
	t.Helper()
	p := []byte{2, 180, 0, 0} // version 2, TTL 180, checksum (not verified)
	for _, b := range tlvs {
		p = append(p, b...)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: swMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, EthernetType: layers.EthernetTypeLLC},
		&layers.LLC{DSAP: 0xaa, SSAP: 0xaa, Control: 3},
		&layers.SNAP{OrganizationalCode: []byte{0, 0, 0x0c}, Type: layers.EthernetTypeCiscoDiscovery},
		gopacket.Payload(p)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var switchTLVs = [][]byte{
	str(1, "sw1.example.net"),
	// one IPv4 address: NLPID, len 1, 0xcc, addr len 4, addr
	tlv(2, 0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 192, 0, 2, 10),
	str(3, "GigabitEthernet1/0/24"),
	tlv(4, 0, 0, 0, 0x29), // router, switch, IGMP
	str(5, "Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.6.4, RELEASE SOFTWARE (fc1)"),
	str(6, "cisco C9300-48P"),
	str(9, "CAMPUS"),
	tlv(10, 0, 10),
}

func TestCDPSwitch(t *testing.T) {
	f := frame(t, switchTLVs...)
	res := parsertest.Parse(t, New(), f)
	parsertest.WantHints(t, res, swMAC.String(), "hostname=sw1.example.net", "model=cisco C9300-48P", "vendor=Cisco",
		"software_version=17.6.4", "device_type=switch", "ip=192.0.2.10", "vlan=10")
	d := res.Detail.(*Detail)
	parsertest.Equal(t, "caps", d.Capabilities, []string{"router", "switch", "igmp"})
	parsertest.Equal(t, "info", res.Info, "sw1.example.net cisco C9300-48P port GigabitEthernet1/0/24")

	ts := parsertest.Tshark(t, f, "cdp.deviceid", "cdp.platform", "cdp.portid", "cdp.native_vlan", "cdp.vtp_management_domain", "cdp.nrgyz.ip_address")
	parsertest.Equal(t, "device id", d.DeviceID, ts["cdp.deviceid"])
	parsertest.Equal(t, "platform", d.Platform, ts["cdp.platform"])
	parsertest.Equal(t, "port", d.PortID, ts["cdp.portid"])
	parsertest.Equal(t, "native vlan", d.NativeVLAN, ts["cdp.native_vlan"])
	parsertest.Equal(t, "vtp", d.VTPDomain, ts["cdp.vtp_management_domain"])
	parsertest.Equal(t, "address", d.Addresses[0], ts["cdp.nrgyz.ip_address"])
}

func TestCDPPhone(t *testing.T) {
	res := parsertest.Parse(t, New(), frame(t,
		str(1, "SEP001B54112233"), str(3, "Port 1"), tlv(4, 0, 0, 0x04, 0x90), // host, phone, remotely managed
		str(5, "sip88xx.14-1-1MN-366"), str(6, "Cisco IP Phone 8865")))
	parsertest.WantHints(t, res, "", "device_type=phone", "software_version=sip88xx.14-1-1MN-366", "model=Cisco IP Phone 8865")
}

func TestCDPMalformedKeepsEarlierTLVs(t *testing.T) {
	bad := tlv(2, 0, 0, 0, 1, 9) // address TLV with an invalid protocol type
	res, err := New().Parse(parsertest.Packet(t, frame(t, str(1, "r1"), str(6, "cisco ISR4331"), bad)))
	if err != nil {
		t.Fatal(err)
	}
	parsertest.WantHints(t, res, "", "hostname=r1", "model=cisco ISR4331")
}

func TestNotCDP(t *testing.T) {
	pk := parsertest.Packet(t, frame(t, switchTLVs...))
	pk.SNAP.Type = 0x2004 // DTP
	if New().Sniff(pk) != 0 {
		t.Fatal("sniff")
	}
	if _, err := New().Parse(pk); err == nil {
		t.Fatal("parse should fail")
	}
}
