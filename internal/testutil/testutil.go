// Package testutil provides packet builders, pcap helpers and a tshark runner
// for tests. It is not used by production code.
package testutil

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

var (
	MACA = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x0a}
	MACB = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x0b}
)

// Frame describes an inner test frame.
type Frame struct {
	SrcMAC, DstMAC net.HardwareAddr
	VLAN           uint16 // 0 = untagged
	PCP            uint8
	SrcIP, DstIP   net.IP // IPv4 or IPv6; nil = ARP request
	Proto          string // "tcp", "udp", "icmp"
	SrcPort        uint16
	DstPort        uint16
	TCPSyn, TCPAck bool
	Seq, Ack       uint32 // TCP sequence/acknowledgement numbers
	PayloadLen     int
	Payload        []byte // used instead of PayloadLen filler when set
}

// Build serialises f into an Ethernet frame.
func (f Frame) Build(t testing.TB) []byte {
	t.Helper()
	src, dst := f.SrcMAC, f.DstMAC
	if src == nil {
		src = MACA
	}
	if dst == nil {
		dst = MACB
	}
	var ls []gopacket.SerializableLayer
	eth := &layers.Ethernet{SrcMAC: src, DstMAC: dst}
	ls = append(ls, eth)

	var next layers.EthernetType
	var netLayer gopacket.NetworkLayer
	var ipProto layers.IPProtocol
	switch f.Proto {
	case "tcp":
		ipProto = layers.IPProtocolTCP
	case "udp":
		ipProto = layers.IPProtocolUDP
	case "icmp":
		ipProto = layers.IPProtocolICMPv4
		if f.SrcIP.To4() == nil {
			ipProto = layers.IPProtocolICMPv6
		}
	}

	var inner []gopacket.SerializableLayer
	switch {
	case f.SrcIP == nil:
		next = layers.EthernetTypeARP
		inner = append(inner, &layers.ARP{
			AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
			HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
			SourceHwAddress: src, SourceProtAddress: net.IP{10, 0, 0, 1}.To4(),
			DstHwAddress: make([]byte, 6), DstProtAddress: net.IP{10, 0, 0, 2}.To4(),
		})
	case f.SrcIP.To4() != nil:
		next = layers.EthernetTypeIPv4
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: ipProto, SrcIP: f.SrcIP.To4(), DstIP: f.DstIP.To4()}
		netLayer = ip
		inner = append(inner, ip)
	default:
		next = layers.EthernetTypeIPv6
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: ipProto, SrcIP: f.SrcIP, DstIP: f.DstIP}
		netLayer = ip
		inner = append(inner, ip)
	}
	switch f.Proto {
	case "tcp":
		tcp := &layers.TCP{SrcPort: layers.TCPPort(f.SrcPort), DstPort: layers.TCPPort(f.DstPort), SYN: f.TCPSyn, ACK: f.TCPAck, Window: 1024,
			Seq: f.Seq, Ack: f.Ack}
		_ = tcp.SetNetworkLayerForChecksum(netLayer)
		inner = append(inner, tcp)
	case "udp":
		udp := &layers.UDP{SrcPort: layers.UDPPort(f.SrcPort), DstPort: layers.UDPPort(f.DstPort)}
		_ = udp.SetNetworkLayerForChecksum(netLayer)
		inner = append(inner, udp)
	case "icmp":
		if ipProto == layers.IPProtocolICMPv4 {
			inner = append(inner, &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(8, 0), Id: 1, Seq: 1})
		} else {
			ic := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(128, 0)}
			_ = ic.SetNetworkLayerForChecksum(netLayer)
			inner = append(inner, ic, &layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1})
		}
	}
	if f.Payload != nil {
		inner = append(inner, gopacket.Payload(f.Payload))
	} else if f.PayloadLen > 0 {
		inner = append(inner, gopacket.Payload(bytes.Repeat([]byte{0xAB}, f.PayloadLen)))
	}

	if f.VLAN != 0 {
		eth.EthernetType = layers.EthernetTypeDot1Q
		ls = append(ls, &layers.Dot1Q{VLANIdentifier: f.VLAN, Priority: f.PCP, Type: next})
	} else {
		eth.EthernetType = next
	}
	ls = append(ls, inner...)
	return serialize(t, ls...)
}

// WrapOuter builds Ethernet + IPv4/IPv6 (proto 47) around a GRE payload, as a
// collector would see it on the wire.
func WrapOuter(t testing.TB, src, dst net.IP, gre []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: MACA, DstMAC: MACB}
	if src.To4() != nil {
		eth.EthernetType = layers.EthernetTypeIPv4
		return serialize(t, eth, &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolGRE,
			SrcIP: src.To4(), DstIP: dst.To4()}, gopacket.Payload(gre))
	}
	eth.EthernetType = layers.EthernetTypeIPv6
	return serialize(t, eth, &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolGRE,
		SrcIP: src, DstIP: dst}, gopacket.Payload(gre))
}

func serialize(t testing.TB, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

// WritePcap writes Ethernet frames to a new pcap file at path.
func WritePcap(t testing.TB, path string, frames ...[]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	ts := time.Unix(1_700_000_000, 0)
	for i, fr := range frames {
		ci := gopacket.CaptureInfo{Timestamp: ts.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(fr), Length: len(fr)}
		if err := w.WritePacket(ci, fr); err != nil {
			t.Fatal(err)
		}
	}
}

// Tshark runs tshark over a pcap and returns one row per packet, each row the
// requested fields in order. The test is skipped if tshark is not installed.
func Tshark(t testing.TB, path string, fields ...string) [][]string {
	t.Helper()
	bin, err := exec.LookPath("tshark")
	if err != nil {
		t.Skip("tshark not installed")
	}
	args := []string{"-n", "-r", path, "-T", "fields", "-E", "separator=|", "-E", "occurrence=a", "-E", "aggregator=,"}
	for _, f := range fields {
		args = append(args, "-e", f)
	}
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		t.Fatalf("tshark: %v", err)
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if line != "" {
			rows = append(rows, strings.Split(line, "|"))
		}
	}
	return rows
}

// Collector is a fake transport that records every GRE payload sent.
type Collector struct {
	mu      sync.Mutex
	Packets [][]byte
	Err     error // returned from Send if set
}

func (c *Collector) Send(gre []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Err != nil {
		return c.Err
	}
	c.Packets = append(c.Packets, append([]byte(nil), gre...))
	return nil
}

func (c *Collector) Close() error { return nil }

func (c *Collector) Sent() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.Packets)
}

// WriteOuterPcap writes the collected packets to path as a collector would
// see them, with outer IP addresses src -> dst.
func (c *Collector) WriteOuterPcap(t testing.TB, path string, src, dst net.IP) {
	t.Helper()
	var frames [][]byte
	for _, p := range c.Sent() {
		frames = append(frames, WrapOuter(t, src, dst, p))
	}
	WritePcap(t, path, frames...)
}
