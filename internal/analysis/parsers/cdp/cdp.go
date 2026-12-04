// Package cdp extracts device identity from Cisco Discovery Protocol frames.
package cdp

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"erspan-generator/internal/analysis"
)

type Parser struct{}

func New() *Parser { return &Parser{} }

func (*Parser) Name() string                     { return "cdp" }
func (*Parser) Transports() []analysis.Transport { return []analysis.Transport{analysis.TransportL2} }
func (*Parser) DefaultPorts() []uint16           { return nil }

var ciscoOUI = []byte{0x00, 0x00, 0x0c}

func isCDP(pk *analysis.Packet) bool {
	return pk.SNAP != nil && bytes.Equal(pk.SNAP.OrganizationalCode, ciscoOUI) && pk.SNAP.Type == layers.EthernetTypeCiscoDiscovery
}

func (*Parser) Sniff(pk *analysis.Packet) int {
	if isCDP(pk) {
		return 100
	}
	return 0
}

// Detail is the per-packet CDP summary.
type Detail struct {
	DeviceID     string   `json:"device_id"`
	PortID       string   `json:"port_id,omitempty"`
	Platform     string   `json:"platform,omitempty"`
	Version      string   `json:"version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Addresses    []string `json:"addresses,omitempty"`
	NativeVLAN   uint16   `json:"native_vlan,omitempty"`
	VTPDomain    string   `json:"vtp_domain,omitempty"`
	SysName      string   `json:"sys_name,omitempty"`
	Location     string   `json:"location,omitempty"`
}

// versionRE finds the release in banners like "Cisco IOS Software, ...,
// Version 15.2(4)E10, RELEASE SOFTWARE (fc2)".
var versionRE = regexp.MustCompile(`(?i)\bversion:?\s+([0-9][^\s,]*)`)

func (*Parser) Parse(pk *analysis.Packet) (*analysis.Result, error) {
	if !isCDP(pk) {
		return nil, errors.New("cdp: not a CDP frame")
	}
	gp := gopacket.NewPacket(pk.L2Payload, layers.LayerTypeCiscoDiscovery, gopacket.DecodeOptions{NoCopy: true})
	info, _ := gp.Layer(layers.LayerTypeCiscoDiscoveryInfo).(*layers.CiscoDiscoveryInfo)
	if info == nil {
		if e := gp.ErrorLayer(); e != nil {
			return nil, fmt.Errorf("cdp: %w", e.Error())
		}
		return nil, errors.New("cdp: no TLVs")
	}
	// The info layer is added before its TLVs are decoded, so a malformed
	// TLV still leaves the ones before it.
	d := &Detail{
		DeviceID: analysis.Text(info.DeviceID), PortID: analysis.Text(info.PortID),
		Platform: analysis.Text(info.Platform), Version: analysis.Text(info.Version),
		Capabilities: caps(info.Capabilities), NativeVLAN: info.NativeVLAN,
		VTPDomain: analysis.Text(info.VTPDomain), SysName: analysis.Text(info.SysName),
		Location: analysis.Text(info.Location.Location),
	}
	if d.DeviceID == "" && d.Platform == "" {
		return nil, errors.New("cdp: no device ID or platform")
	}
	res := &analysis.Result{Confidence: 95, Detail: d}
	me := pk.Sender()

	res.Hint(me, "hostname", d.DeviceID, "cdp.device-id", 90)
	res.Hint(me, "hostname", d.SysName, "cdp.sys-name", 90)
	res.Hint(me, "model", d.Platform, "cdp.platform", 90)
	if strings.HasPrefix(strings.ToLower(d.Platform), "cisco") {
		res.Hint(me, "vendor", "Cisco", "cdp.platform", 70)
	}
	res.Hint(me, "software", d.Version, "cdp.version", 80)
	if m := versionRE.FindStringSubmatch(d.Version); m != nil {
		res.Hint(me, "software_version", m[1], "cdp.version", 70)
	} else if d.Version != "" && !strings.Contains(d.Version, " ") {
		res.Hint(me, "software_version", d.Version, "cdp.version", 70) // phones send a bare load name
	}
	res.Hint(me, "device_type", deviceType(info.Capabilities), "cdp.capabilities", 70)
	seen := map[string]bool{}
	for _, ip := range append(append([]net.IP(nil), info.Addresses...), info.MgmtAddresses...) {
		if a, ok := netip.AddrFromSlice(ip); ok {
			s := a.Unmap().String()
			if !seen[s] {
				seen[s] = true
				d.Addresses = append(d.Addresses, s)
				res.Hint(me, "ip", s, "cdp.address", 80)
			}
		}
	}
	if d.NativeVLAN != 0 {
		res.Hint(me, "vlan", fmt.Sprint(d.NativeVLAN), "cdp.native-vlan", 70)
	}
	res.Hint(me, "location", d.Location, "cdp.location", 70)

	name := d.DeviceID
	if name == "" {
		name = d.SysName
	}
	res.Info = strings.TrimSpace(fmt.Sprintf("%s %s port %s", name, d.Platform, d.PortID))
	return res, nil
}

func caps(c layers.CDPCapabilities) []string {
	var out []string
	for _, x := range []struct {
		on   bool
		name string
	}{
		{c.L3Router, "router"}, {c.TBBridge, "tb-bridge"}, {c.SPBridge, "sr-bridge"}, {c.L2Switch, "switch"},
		{c.IsHost, "host"}, {c.IGMPFilter, "igmp"}, {c.L1Repeater, "repeater"}, {c.IsPhone, "phone"},
		{c.RemotelyManaged, "remotely-managed"},
	} {
		if x.on {
			out = append(out, x.name)
		}
	}
	return out
}

// deviceType picks the most specific capability (switches usually also
// advertise router and IGMP; phones also advertise host and switch).
func deviceType(c layers.CDPCapabilities) string {
	switch {
	case c.IsPhone:
		return "phone"
	case c.L3Router && !c.L2Switch:
		return "router"
	case c.L2Switch, c.TBBridge, c.SPBridge:
		return "switch"
	case c.L1Repeater:
		return "repeater"
	case c.IsHost:
		return "host"
	}
	return ""
}
