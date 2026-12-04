// Package lldp extracts device identity from IEEE 802.1AB LLDP frames,
// including the LLDP-MED inventory and 802.1 port VLAN TLVs.
package lldp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
)

type Parser struct{}

func New() *Parser { return &Parser{} }

func (*Parser) Name() string                     { return "lldp" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportL2} }
func (*Parser) DefaultPorts() []uint16           { return nil }
func (*Parser) Sniff(pk *analysis.Packet) int {
	if pk.EtherType == layers.EthernetTypeLinkLayerDiscovery {
		return 100
	}
	return 0
}

// Detail is the per-packet LLDP summary.
type Detail struct {
	ChassisID       string   `json:"chassis_id"`
	PortID          string   `json:"port_id"`
	PortDescription string   `json:"port_description,omitempty"`
	TTL             uint16   `json:"ttl"`
	SysName         string   `json:"sys_name,omitempty"`
	SysDescription  string   `json:"sys_description,omitempty"`
	Capabilities    []string `json:"capabilities,omitempty"` // enabled
	MgmtAddress     string   `json:"mgmt_address,omitempty"`
	PVID            uint16   `json:"pvid,omitempty"`
	MEDClass        string   `json:"med_class,omitempty"`
}

func (*Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	if pk.EtherType != layers.EthernetTypeLinkLayerDiscovery {
		return nil, errors.New("lldp: not an LLDP frame")
	}
	gp := gopacket.NewPacket(pk.L2Payload, layers.LayerTypeLinkLayerDiscovery, gopacket.DecodeOptions{NoCopy: true})
	l, _ := gp.Layer(layers.LayerTypeLinkLayerDiscovery).(*layers.LinkLayerDiscovery)
	if l == nil {
		if e := gp.ErrorLayer(); e != nil {
			return nil, fmt.Errorf("lldp: %w", e.Error())
		}
		return nil, errors.New("lldp: no LLDPDU")
	}
	// The info layer is added before its TLVs are decoded, so a malformed
	// optional TLV still leaves the ones before it.
	info, _ := gp.Layer(layers.LayerTypeLinkLayerDiscoveryInfo).(*layers.LinkLayerDiscoveryInfo)
	if info == nil {
		info = &layers.LinkLayerDiscoveryInfo{}
	}

	d := &Detail{
		ChassisID: chassisID(l.ChassisID), PortID: portID(l.PortID), TTL: l.TTL,
		PortDescription: analysis.Text(info.PortDescription),
		SysName:         analysis.Text(info.SysName), SysDescription: analysis.Text(info.SysDescription),
		Capabilities: caps(info.SysCapabilities.EnabledCap),
	}
	res := &analysis.Result{Confidence: 95, Detail: d}
	me := pk.Sender()

	res.Hint(me, "hostname", info.SysName, "lldp.sys-name", 90)
	res.Hint(me, "software", info.SysDescription, "lldp.sys-desc", 80)
	res.Hint(me, "device_type", deviceType(info.SysCapabilities.EnabledCap), "lldp.capabilities", 70)
	if l.ChassisID.Subtype == layers.LLDPChassisIDSubTypeMACAddr && len(l.ChassisID.ID) == 6 {
		res.Hint(me, "mac", d.ChassisID, "lldp.chassis-id", 70)
	}
	if a, ok := mgmtAddr(info.MgmtAddress); ok {
		d.MgmtAddress = a
		res.Hint(me, "ip", a, "lldp.mgmt-address", 80)
	}
	if i8021, err := info.Decode8021(); err == nil && i8021.PVID != 0 {
		d.PVID = i8021.PVID
		res.Hint(me, "vlan", fmt.Sprint(i8021.PVID), "lldp.8021.pvid", 70)
	}
	if hasOUI(info, layers.IEEEOUIMedia) {
		// DecodeMedia stops at the first malformed MED TLV but returns what
		// it has decoded so far.
		m, _ := info.DecodeMedia()
		if m.MediaCapabilities.Class != layers.LLDPMediaClassUndefined {
			d.MEDClass = m.MediaCapabilities.Class.String()
		}
		for _, f := range []struct{ field, value, src string }{
			{"vendor", m.Manufacturer, "lldp-med.manufacturer"},
			{"model", m.Model, "lldp-med.model"},
			{"serial", m.SerialNumber, "lldp-med.serial"},
			{"hardware_version", m.HardwareRevision, "lldp-med.hardware-revision"},
			{"firmware_version", m.FirmwareRevision, "lldp-med.firmware-revision"},
			{"software_version", m.SoftwareRevision, "lldp-med.software-revision"},
			{"asset_id", m.AssetID, "lldp-med.asset-id"},
		} {
			res.Hint(me, f.field, f.value, f.src, 95)
		}
	}

	name := d.SysName
	if name == "" {
		name = d.ChassisID
	}
	res.Info = fmt.Sprintf("%s port %s", name, d.PortID)
	if len(d.Capabilities) > 0 {
		res.Info += " (" + strings.Join(d.Capabilities, ",") + ")"
	}
	return res, nil
}

func hasOUI(info *layers.LinkLayerDiscoveryInfo, oui layers.IEEEOUI) bool {
	for _, o := range info.OrgTLVs {
		if o.OUI == oui {
			return true
		}
	}
	return false
}

func chassisID(c layers.LLDPChassisID) string {
	switch c.Subtype {
	case layers.LLDPChassisIDSubTypeMACAddr:
		if len(c.ID) == 6 {
			return net.HardwareAddr(c.ID).String()
		}
	case layers.LLDPChassisIDSubTypeNetworkAddr:
		if s, ok := netAddr(c.ID); ok {
			return s
		}
	}
	return idText(c.ID)
}

func portID(p layers.LLDPPortID) string {
	switch p.Subtype {
	case layers.LLDPPortIDSubtypeMACAddr:
		if len(p.ID) == 6 {
			return net.HardwareAddr(p.ID).String()
		}
	case layers.LLDPPortIDSubtypeNetworkAddr:
		if s, ok := netAddr(p.ID); ok {
			return s
		}
	}
	return idText(p.ID)
}

// netAddr decodes an IANA address family byte followed by the address.
func netAddr(b []byte) (string, bool) {
	if len(b) < 1 {
		return "", false
	}
	return mgmtAddr(layers.LLDPMgmtAddress{Subtype: layers.IANAAddressFamily(b[0]), Address: b[1:]})
}

func mgmtAddr(m layers.LLDPMgmtAddress) (string, bool) {
	if (m.Subtype == layers.IANAAddressFamilyIPV4 && len(m.Address) == 4) ||
		(m.Subtype == layers.IANAAddressFamilyIPV6 && len(m.Address) == 16) {
		a, _ := netip.AddrFromSlice(m.Address)
		return a.String(), true
	}
	return "", false
}

func idText(b []byte) string {
	if analysis.Printable(b) {
		return analysis.Text(string(b))
	}
	return fmt.Sprintf("%x", b)
}

func caps(c layers.LLDPCapabilities) []string {
	var out []string
	for _, x := range []struct {
		on   bool
		name string
	}{
		{c.Other, "other"}, {c.Repeater, "repeater"}, {c.Bridge, "bridge"}, {c.WLANAP, "wlan-ap"},
		{c.Router, "router"}, {c.Phone, "phone"}, {c.DocSis, "docsis"}, {c.StationOnly, "station"},
		{c.CVLAN, "c-vlan"}, {c.SVLAN, "s-vlan"}, {c.TMPR, "tpmr"},
	} {
		if x.on {
			out = append(out, x.name)
		}
	}
	return out
}

// deviceType picks the most specific enabled capability: a phone also
// bridges its PC port, and most switches and APs can route.
func deviceType(c layers.LLDPCapabilities) string {
	switch {
	case c.Phone:
		return "phone"
	case c.WLANAP:
		return "wlan-ap"
	case c.Router:
		return "router"
	case c.Bridge:
		return "switch"
	case c.DocSis:
		return "cable-modem"
	case c.Repeater:
		return "repeater"
	case c.StationOnly:
		return "station"
	}
	return ""
}
