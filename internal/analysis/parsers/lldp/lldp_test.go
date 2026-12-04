package lldp

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis/parsertest"
)

var phoneMAC = net.HardwareAddr{0x00, 0x1b, 0x54, 0x11, 0x22, 0x33}

func tlv(typ int, v ...[]byte) []byte {
	var val []byte
	for _, b := range v {
		val = append(val, b...)
	}
	h := make([]byte, 2)
	binary.BigEndian.PutUint16(h, uint16(typ)<<9|uint16(len(val)))
	return append(h, val...)
}

func org(oui []byte, sub byte, v string) []byte { return tlv(127, oui, []byte{sub}, []byte(v)) }

var (
	ouiMED  = []byte{0x00, 0x12, 0xbb}
	oui8021 = []byte{0x00, 0x80, 0xc2}
)

// frame builds an LLDP-MED frame like an IP phone sends.
func frame(t *testing.T, extra ...[]byte) []byte {
	t.Helper()
	var p []byte
	p = append(p, tlv(1, []byte{4}, phoneMAC)...)
	p = append(p, tlv(2, []byte{5}, []byte("Port 1"))...)
	p = append(p, tlv(3, []byte{0, 120})...)
	p = append(p, tlv(4, []byte("SW PORT"))...)
	p = append(p, tlv(5, []byte("SEP001B54112233"))...)
	p = append(p, tlv(6, []byte("Cisco IP Phone 8865, V3, sip88xx.14-1-1"))...)
	p = append(p, tlv(7, []byte{0x00, 0x24, 0x00, 0x24})...) // bridge + telephone
	p = append(p, tlv(8, []byte{5, 1, 10, 1, 2, 3, 2, 0, 0, 0, 1, 0})...)
	p = append(p, tlv(127, oui8021, []byte{1, 0, 100})...)       // PVID 100
	p = append(p, tlv(127, ouiMED, []byte{1, 0x00, 0x33, 3})...) // caps, class III
	p = append(p, org(ouiMED, 5, "V3")...)
	p = append(p, org(ouiMED, 6, "1.2.3")...)
	p = append(p, org(ouiMED, 7, "sip88xx.14-1-1")...)
	p = append(p, org(ouiMED, 8, "FCH1234ABCD")...)
	p = append(p, org(ouiMED, 9, "Cisco Systems, Inc.")...)
	p = append(p, org(ouiMED, 10, "CP-8865")...)
	p = append(p, org(ouiMED, 11, "ASSET-42")...)
	for _, e := range extra {
		p = append(p, e...)
	}
	p = append(p, 0, 0)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{},
		&layers.Ethernet{SrcMAC: phoneMAC, DstMAC: net.HardwareAddr{0x01, 0x80, 0xc2, 0, 0, 0x0e}, EthernetType: layers.EthernetTypeLinkLayerDiscovery},
		gopacket.Payload(p)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestLLDPMED(t *testing.T) {
	f := frame(t)
	res := parsertest.Parse(t, New(), f)
	mac := phoneMAC.String()
	parsertest.WantHints(t, res, mac,
		"hostname=SEP001B54112233", "software=Cisco IP Phone 8865, V3, sip88xx.14-1-1", "device_type=phone",
		"mac="+mac, "ip=10.1.2.3", "vlan=100",
		"vendor=Cisco Systems, Inc.", "model=CP-8865", "serial=FCH1234ABCD", "hardware_version=V3",
		"firmware_version=1.2.3", "software_version=sip88xx.14-1-1", "asset_id=ASSET-42")
	d := res.Detail.(*Detail)
	parsertest.Equal(t, "info", res.Info, "SEP001B54112233 port Port 1 (bridge,phone)")
	parsertest.Equal(t, "class", d.MEDClass, "Endpoint Class III")

	ts := parsertest.Tshark(t, f, "lldp.chassis.id.mac", "lldp.port.id", "lldp.tlv.system.name", "lldp.mgn.addr.ip4",
		"lldp.ieee.802_1.port_vlan.id", "lldp.media.model", "lldp.media.sn", "lldp.media.manufacturer", "lldp.media.software")
	parsertest.Equal(t, "chassis", d.ChassisID, ts["lldp.chassis.id.mac"])
	parsertest.Equal(t, "port", d.PortID, ts["lldp.port.id"])
	parsertest.Equal(t, "sysname", d.SysName, ts["lldp.tlv.system.name"])
	parsertest.Equal(t, "mgmt", d.MgmtAddress, ts["lldp.mgn.addr.ip4"])
	parsertest.Equal(t, "pvid", d.PVID, ts["lldp.ieee.802_1.port_vlan.id"])
	parsertest.WantHints(t, res, mac, "model="+ts["lldp.media.model"], "serial="+ts["lldp.media.sn"],
		"vendor="+ts["lldp.media.manufacturer"], "software_version="+ts["lldp.media.software"])
}

func TestMalformedOptionalTLVKeepsEarlierOnes(t *testing.T) {
	// A management address TLV too short to be valid: gopacket errors out
	// after decoding the TLVs before it.
	f := frame(t, tlv(8, []byte{5, 1, 10}))
	res, err := New().Parse(parsertest.Packet(t, f))
	if err != nil {
		t.Fatal(err)
	}
	parsertest.WantHints(t, res, "", "hostname=SEP001B54112233")
}

func TestNotLLDP(t *testing.T) {
	pk := parsertest.Packet(t, frame(t))
	pk.EtherType = layers.EthernetTypeIPv4
	if New().Sniff(pk) != 0 {
		t.Fatal("sniff")
	}
	if _, err := New().Parse(pk); err == nil {
		t.Fatal("parse should fail")
	}
	pk = parsertest.Packet(t, frame(t))
	pk.L2Payload = pk.L2Payload[:5]
	if _, err := New().Parse(pk); err == nil {
		t.Fatal("truncated LLDPDU should fail")
	}
}
