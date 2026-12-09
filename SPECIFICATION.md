# ERSPAN Generator — Specification

## 1. Purpose

A single tool, `erspan`, that operates in one of two modes per run:

- **send** — promiscuously captures L2 frames from a NIC (or replays a pcap
  file), encapsulates each frame in Cisco-compatible **ERSPAN Type II** over
  GRE, and transmits it to one IPv4 or IPv6 destination.
- **recv** — captures ERSPAN Type II traffic, decapsulates it, logs key
  attributes of each inner frame, and optionally writes the inner frames to a
  pcap file.

Both modes are fully controllable from a **TUI** and from a **headless CLI**
(flags and/or a YAML config file). A **web UI** is planned; the architecture
(§7) keeps all functionality in a UI-agnostic engine so that it can be added
without touching capture/encap/decap code.

Supported platforms: **Linux** and **macOS** (amd64, arm64).

## 2. Implementation choices

| Concern | Choice | Rationale |
|---|---|---|
| Language | Go (≥ 1.26) | Mature packet + TUI libraries, natural concurrency model for capture→encap→send pipelines |
| Capture | libpcap via `github.com/gopacket/gopacket/pcap` (cgo) | Only portable promiscuous L2 capture across Linux/macOS |
| Packet decode | `github.com/gopacket/gopacket/layers` | Proven decoders for Ethernet/802.1Q/IPv4/IPv6/TCP/UDP/ICMP |
| ERSPAN/GRE codec | Own implementation (`internal/erspan`) | ~100 LoC, full control of every bit, trivially unit-testable |
| Transmit | Raw IP sockets (`ip4:gre` / `ip6:gre`), kernel builds the outer IP header | Kernel handles routing, source selection, neighbour resolution, fragmentation |
| pcap write | `github.com/gopacket/gopacket/pcapgo` | Pure Go |
| TUI | Bubble Tea v2 / Bubbles v2 / Lip Gloss v2 (`charm.land/...`) | Best-in-class Go TUI stack |
| Config | YAML via `go.yaml.in/yaml/v3` | Human-editable |
| Licence | MIT | |

Consequence of cgo: builds need libpcap headers (`libpcap-dev` on Debian/Ubuntu,
`libpcap-devel` on RHEL/Fedora, bundled with Xcode CLT on macOS). Cross-compiling
Linux binaries from macOS is done in a container.

## 3. Wire format

### 3.1 Outer packet

```
[ IPv4 (20B) | IPv6 (40B) ] [ GRE (8B) ] [ ERSPAN II (8B) ] [ original L2 frame ]
```

Overhead: **36 bytes** (IPv4) / **56 bytes** (IPv6). IP protocol / next header = 47.

### 3.2 GRE header (RFC 2784 + RFC 2890 sequence number)

| Field | Value |
|---|---|
| C, R, K | 0 |
| S | 1 (sequence number present — required for Type II) |
| Version | 0 |
| Protocol type | `0x88BE` |
| Sequence number | 32-bit, starts at 0 per run, increments per transmitted packet, wraps |

### 3.3 ERSPAN Type II header (8 bytes)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Ver  |          VLAN         | COS | En|T|    Session ID     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Reserved         |                  Index                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Bits | Sender behaviour |
|---|---|---|
| Ver | 4 | `1` (Type II) |
| VLAN | 12 | VID of the outermost 802.1Q/802.1ad tag of the inner frame, else 0 |
| COS | 3 | PCP of that tag, else 0 |
| En | 2 | `11` (VLAN tag preserved in frame) if tagged, else `00` (original untagged) |
| T | 1 | `1` if the inner frame was truncated (by snaplen or by MTU truncation), else 0 |
| Session ID | 10 | Configurable, 0–1023, default 1 |
| Reserved | 12 | 0 |
| Index | 20 | Configurable, 0–1048575, default 0 (port index) |

The inner frame is carried verbatim (no FCS) as captured, including any VLAN
tags that libpcap delivers (libpcap on Linux re-inserts tags stripped by NIC
offload).

Conformance reference: Wireshark/tshark's `erspan` dissector must decode every
field identically to what was encoded. No Cisco device is available for
validation at present.

## 4. Send mode

### 4.1 Source

Exactly one of:
- **Live interface** — opened with libpcap, promiscuous (default on,
  configurable), snaplen default 65535, immediate mode on.
  The interface link type must be Ethernet (`DLT_EN10MB`); anything else
  (e.g. macOS `lo0`, Linux `any`) is rejected with a clear error, as ERSPAN
  carries Ethernet frames.
- **pcap/pcapng file** — replayed as fast as possible, link type must be Ethernet.

An optional user **BPF filter** applies to either source.

### 4.2 Feedback-loop exclusion

When capturing live, the tool **always** ANDs an exclusion onto the BPF filter
so that its own ERSPAN output is never re-captured:

```
IPv4 dst: (<user filter>) and not (ip proto 47 and dst host <dst>)
IPv6 dst: (<user filter>) and not (ip6 proto 47 and dst host <dst>)
```

(with no user filter, only the `not (...)` part is used).

### 4.3 Destination and tunnel source

- Destination: IPv4 or IPv6 literal, or a hostname (first resolved address;
  `-4`/`-6` restrict family).
- Tunnel source: chosen by the kernel via routing; overridable with `--source`
  (must be a local address of the same family).

### 4.4 Oversize handling (`--oversize truncate|fragment`)

`maxInner = MTU − outerIPHeader − 16`. MTU is that of the egress interface for
the destination (discovered via route lookup) unless overridden by `--mtu`.

- **truncate** (default): frames longer than `maxInner` are cut to `maxInner`
  and the ERSPAN `T` bit is set. Outer packets never exceed the MTU.
- **fragment**: frames are sent whole; the kernel fragments the outer IP packet
  (IPv4: DF cleared, Linux `IP_PMTUDISC_DONT`; IPv6: source fragmentation).
  Frames that would exceed the 65535-byte IP payload limit are truncated
  (T bit set) regardless.

Note for users: with GRO/LRO/TSO enabled, libpcap can see "super-frames" far
larger than the wire MTU. The README documents disabling offloads for faithful
mirroring.

### 4.5 Send statistics

captured, sent packets, sent bytes (outer IP payload), truncated, send errors,
pcap kernel drops (`ps_drop`), interface drops (`ps_ifdrop`), plus derived
pps / bps (computed from successive snapshots).

## 5. Receive mode

### 5.1 Source

Exactly one of:
- **Live interface** — libpcap, BPF `ip proto 47 or ip6 proto 47 or ip6 proto 44`
  (44 = IPv6 fragment header). Supported link types: Ethernet, Null/Loopback
  (macOS `lo0`), Linux SLL (`any`), raw IP.
  Default interface: `any` on Linux; required on macOS.
- **pcap/pcapng file** containing ERSPAN traffic (offline analysis / testing).

### 5.2 Processing

1. Decode outer link + IP layer.
2. Reassemble IP fragments (IPv4 via gopacket `ip4defrag`; IPv6 via an internal
   reassembler keyed on (src, dst, identification), 30 s timeout, bounded memory).
3. Parse GRE; packets that are not `S=1, proto 0x88BE` are counted as
   `non-erspan` and dropped. ERSPAN `Ver != 1` counted as `unsupported` and dropped.
4. Apply filters: `--session-id` (single ID, default any), `--from` (outer
   source IP, default any).
5. Sequence tracking per (outer src, session ID): gap → `seq_lost += seq − expected`;
   `seq < expected` → `seq_reordered++`.
6. Decode the inner Ethernet frame and emit a **Record** (§5.3).
7. Optionally write the inner frame to a pcap file (`--write`, link type
   Ethernet, original capture timestamp, truncated length preserved).

On Linux without `ip_gre` loaded, the kernel replies to every received GRE
packet with ICMP protocol-unreachable. Receive mode therefore opens (and
drains) raw `ip4:gre` / `ip6:gre` sockets for the duration of a live capture to
suppress this. The same is done on macOS (harmless).

### 5.3 Record fields

| Field | Description |
|---|---|
| time | Capture timestamp of the outer packet |
| outer_src / outer_dst | Outer IP addresses |
| session_id | ERSPAN session ID |
| seq | GRE sequence number |
| vlan, cos | From the ERSPAN header |
| truncated | ERSPAN T bit |
| src_mac / dst_mac | Inner Ethernet addresses |
| ethertype | Inner EtherType (after any VLAN tags) |
| src_ip / dst_ip | Inner IPv4/IPv6 addresses (or ARP sender/target protocol address) |
| src_port / dst_port | TCP/UDP ports (0 if n/a) |
| protocol | `TCP`, `UDP`, `SCTP`, `ICMP`, `ICMPv6`, `ARP`, `ip/<n>` for other IP protocols, or the EtherType in hex |
| tcp_flags | e.g. `SA`, `PA`, `F`, `R` |
| icmp | `{type, code}`, ICMP(v6) only (column renders `type/code`) |
| length | Inner frame captured length |

Records are JSON-serialisable (snake_case tags) for headless `--json` output and
the future web UI.

### 5.4 Receive statistics

packets received, ERSPAN decoded, non-erspan, unsupported, decode errors,
filtered out, fragments reassembled, seq lost, seq reordered, written to pcap,
pcap kernel drops, plus derived pps / bps.

## 6. User interfaces

### 6.1 CLI

```
erspan                      # TUI (same as `erspan tui`)
erspan tui   [-c FILE]      # TUI, optionally preloaded from config file
erspan send  [flags]        # headless send
erspan recv  [flags]        # headless receive
erspan ifaces               # list capture interfaces (name, MTU, addresses)
erspan version
```

Common flags: `-c, --config FILE` (flags override file values),
`--stats-interval DURATION` (headless periodic stats to stderr, default 5s,
0 = off).

`send` flags: `-i/--interface`, `-r/--read FILE`, `-d/--dest`, `--source`,
`-4`, `-6`, `--session-id`, `--index`, `-f/--filter`, `--snaplen`,
`--promisc` (bool, default true), `--oversize truncate|fragment`, `--mtu`.

`recv` flags: `-i/--interface`, `-r/--read FILE`, `--session-id`, `--from`,
`-w/--write FILE`, `--json`, `--columns`, plus the analysis flags of §9.9.

Headless runs stop cleanly on SIGINT/SIGTERM (and at EOF for file sources),
printing final statistics. Exit code non-zero on startup failure.

### 6.2 TUI

Single-screen app with panes:

- **Header** — mode (send/recv), state (stopped/running/error), key hints.
- **Config pane** — editable form of every option for the current mode;
  interface field has a picker populated from the interface list.
- **Stats pane** — live counters and rates, refreshed ~4×/s.
- **Bottom pane** (recv) — tabs **Packets | Flows | Assets** (`1`/`2`/`3`).
  Packets: scrolling table of Records, ring buffer of the last 10 000,
  follow/pause, column visibility toggles. Flows: active flows polled from
  the engine (most recent first, at most 5 000) followed by the last 2 000
  ended flows from flow events. Assets: the resolved inventory, with an
  `enter` detail view of every field, value, confidence, count, last seen
  and source. Flows and Assets refresh at most once a second, and only while
  visible (an inventory snapshot re-resolves every observation). `/` sets a
  protocol filter (comma-separated parser names, validated) applied to all
  three tabs: packets by decoded protocol, flows by application, assets by
  protocols spoken. `x` on an asset opens a prompt pre-filled with its MAC,
  to be confirmed or trimmed to a prefix, and adds it to the MAC exclusion
  list (§9.7). `X` opens the list editor: add, edit or delete entries, or `E`
  to edit the file in `$VISUAL`/`$EDITOR` (`vi`), re-read when the editor
  exits. Invalid lines are listed, not fatal.
- **Status line** — last error / informational message.

Key bindings (indicative): `tab` cycle focus, `m` toggle mode (when stopped),
`s` start/stop, `c` column chooser, `p` pause/follow log, `i` interface picker,
`1`/`2`/`3` bottom-pane tab, `/` protocol filter, `enter` asset detail,
`x` exclude the selected asset's MAC, `X` exclusion list,
`ctrl+s` save config, `ctrl+o` load config, `q`/`ctrl+c` quit.
Config is only editable while stopped.

### 6.3 Config file (YAML)

```yaml
mode: send            # send | recv
send:
  interface: en0
  read_file: ""
  destination: 192.0.2.10
  family: ""          # "", "4", "6"
  source: ""
  session_id: 1
  index: 0
  filter: ""
  snaplen: 65535
  promiscuous: true
  oversize: truncate  # truncate | fragment
  mtu: 0              # 0 = discover
recv:
  interface: ""
  read_file: ""
  session_id: -1      # -1 = any
  from: ""
  write_file: ""
ui:
  columns: [time, session_id, src_mac, dst_mac, src_ip, src_port, dst_ip, dst_port, protocol, length]
```

### 6.4 Privileges

- Linux: root, or `setcap cap_net_raw,cap_net_admin+eip erspan`.
- macOS: root for `send` (raw sockets). Live `recv` needs BPF access (root or
  Wireshark's ChmodBPF); the ICMP-suppression raw socket is best-effort and its
  failure is only a warning.
- File-based operation (`send --read` still needs a raw socket; `recv --read`
  needs no privileges).

Permission failures produce an explicit, actionable error message.

## 7. Architecture

```
cmd/erspan            CLI entry: flag parsing, headless runner, launches TUI
internal/config       Config types, defaults, validation, YAML load/save
internal/erspan       GRE + ERSPAN II encode/decode (pure, no I/O)
internal/capture      libpcap live/offline sources, BPF composition, link-type checks, interface listing
internal/transport    Raw-socket GRE transmitter (v4/v6), per-OS sockopts, MTU discovery
internal/sender       Pipeline: Source → encap (truncate, seq, VLAN/COS/En) → Transport; stats
internal/receiver     Pipeline: Source → reassembly → decap → filter → seq tracking → Record / pcap writer; stats
internal/analysis     Packet context, Result/Hint types, parser registry + failover, flow table, transaction matching
internal/analysis/parsers/<proto>  Passive decoders (lldp, cdp, dhcp, dns, radius, bacnet, modbus, hl7, dicom, tls); parsers/all lists them
internal/assets       Asset inventory: hint merging, subject resolution, router detection
internal/refdata      Embedded OUI / IANA PEN / BACnet vendor / DICOM UID-root tables
internal/engine       Manager: the only API UIs use
internal/tui          Bubble Tea front-end (client of engine.Manager)
(future) internal/web HTTP + WebSocket front-end (client of engine.Manager)
```

### 7.1 engine.Manager contract

```go
func NewManager(cfg config.Config) *Manager
func (m *Manager) Config() config.Config
func (m *Manager) SetConfig(cfg config.Config) error   // validated; error if running
func (m *Manager) Start() error                         // runs current mode
func (m *Manager) Stop() error
func (m *Manager) Status() Status                       // mode, state, last error, stats snapshot (JSON-able)
func (m *Manager) Subscribe(buf int) (<-chan Event, func()) // Records + state changes; non-blocking fan-out
```

- Multiple concurrent subscribers (TUI today, web UI + TUI tomorrow).
- Slow subscribers lose events (counted), never stall the data path.
- All types crossing this boundary are plain structs with JSON tags.
- Sources and transports are interfaces so pipelines are testable without
  privileges (fake transport writing a synthetic pcap; offline sources).

## 8. Testing strategy

- **Unit** (no privileges): codec round-trip and bit-exact golden bytes; BPF
  composition; config validation/YAML round-trip; truncation/MTU maths; VLAN/COS/En
  derivation; sequence tracking; IPv6 reassembly; Record extraction.
- **Conformance** (needs `tshark`, skipped if absent): sender output written to
  pcap with synthetic outer headers, decoded by tshark, every ERSPAN/GRE field and
  the inner frame asserted.
- **Offline end-to-end** (no privileges): pcap replay → sender → fake transport
  → pcap → receiver (offline) → Records match the input frames.
- **Live integration, Linux** (privileged container): a veth pair across two
  network namespaces. The sender captures on `veth0` and sends ERSPAN back out
  of it to the receiver on `veth1` (or `any`). The suite covers IPv4/IPv6 ×
  truncate/fragment with ICMP/TCP/UDP traffic. It verifies the feedback-loop
  exclusion, sent == decoded, no sequence loss, and no ICMP
  protocol-unreachable. It then replays a crafted multi-protocol capture
  through the tunnel and checks the analysis output (§9.11).
- **Live smoke, macOS** (manual `sudo` run by the user, scripted).
- **TUI**: model-level unit tests (key handling, state transitions) against a fake manager.

## 9. Protocol analysis and passive asset identification

### 9.1 Goal

The receive path identifies the **make, model, firmware, serial number and
role of the devices whose traffic is mirrored**, without ever sending a packet
(no active probing). It decodes selected plain-text protocols one frame at a
time, tracks flows, and merges identity "hints" into an asset inventory.
Output is available per packet, per flow and per asset, in any combination.

Analysis is **best effort**. Each frame is parsed on its own (no TCP stream
reassembly), with one bounded exception: the plaintext TLS handshake (§9.5).
Messages that start inside a segment are skipped. Messages that continue past
the segment, or come from truncated frames (ERSPAN T bit), are decoded as far
as their bytes allow and marked `partial`.

### 9.2 Pipeline

```
decapsulated frame → packet context (L2/L3/L4 + payload)
   → flow table (update, direction, TCP state, transaction matching)
   → parser registry (choose candidates, try in order, fail over)
   → Result {protocol, confidence, info, detail, hints, transaction}
   → Record.app (per packet) · Flow.app summary (per flow) · asset inventory (hints)
```

All of it runs in the receiver goroutine. The flow table and asset inventory
are mutex-protected so UIs can take snapshots.

### 9.3 Parser registry and failover

Each parser declares the transports it handles (L2 EtherType/LLC, UDP, TCP)
and default ports, and implements:

- `Sniff(ctx) score` — a cheap signature check (0 = no, 100 = certain).
- `Parse(ctx) (Result, error)` — a full decode, with a confidence in the result.

Candidate order for a frame:
1. the protocol already identified for this flow ("sticky");
2. parsers whose configured ports match either endpoint;
3. if `analysis.sniff` is on (default), every parser for the transport with a
   sniff score ≥ 50, highest first.

Candidates are tried in order. The first result with confidence ≥ 50 wins; a
parse error or low confidence moves on to the next candidate. A flow becomes
sticky after a result with confidence ≥ 80. After 5 consecutive failures the
flow's protocol is cleared and detection starts again. Per-parser
attempt/success/failure counters are exposed in statistics.

Default ports (override per protocol in config or with `--port proto=p1,p2`):

| Protocol | Transport | Default ports | Signature used when sniffing |
|---|---|---|---|
| LLDP | L2 EtherType 0x88CC | — | EtherType |
| CDP | L2 SNAP 00000C/2000 | — | SNAP header |
| DHCPv4 / DHCPv6 | UDP | 67, 68 / 546, 547 | magic cookie 0x63825363 / message type + option framing |
| DNS, mDNS, LLMNR | UDP, TCP | 53, 5353, 5355 | header counts + question parse |
| RADIUS | UDP | 1812, 1813, 1645, 1646, 3799 | code ∈ known set, length field = UDP payload length |
| BACnet/IP, BACnet/Ethernet | UDP / L2 LLC SAP 0x82 | 47808–47823 | BVLC type 0x81 / NPDU version 1 |
| Modbus/TCP | TCP | 502 | MBAP protocol ID 0, length consistent, valid function code |
| HL7 v2 (MLLP) | TCP | 2575 | 0x0B then `MSH` + field separator |
| DICOM UL | TCP | 104, 11112 | PDU type 1–7, PDU length plausible, protocol version 1 (A-ASSOCIATE) |
| TLS | TCP | 443, 2762, 2083, 853, 6514 | handshake record header + ClientHello/ServerHello type (90); any other record header (60) |

gopacket supplies the decoders for LLDP, CDP, DHCPv4/v6 and DNS, called
directly on the selected payload. gopacket's global port→layer map is never
modified. RADIUS attributes are walked by hand: it is a few lines, it keeps
the complete attributes of a truncated frame, and password attributes are
skipped without being copied. BACnet, Modbus, HL7, DICOM and the TLS handshake are decoded
by hand-written passive parsers (X.509 certificates with `crypto/x509`).

### 9.4 Hints

```go
type Hint struct {
    Subject    AssetRef // MAC and/or IP of the device described (may differ from the packet's sender)
    Field      string   // controlled vocabulary, see below
    Value      string
    Source     string   // e.g. "lldp-med.model", "dhcp.opt60", "dicom.impl-version"
    Confidence int      // 0-100
}

type AssetRef struct {
    MAC, IP string
    Sub     string // device reached through MAC/IP, e.g. "bacnet:5:0a" (BACnet network 5, MS/TP address 0x0a)
}
```

`Sub` exists because many identifiable devices are not on the IP network
themselves: BACnet MS/TP controllers behind a BACnet router, serial Modbus
units behind a TCP gateway. Their frames carry the gateway's MAC and IP;
without `Sub`, every device behind a gateway would collapse into the gateway.

Field vocabulary: `vendor`, `model`, `serial`, `hardware_version`,
`firmware_version`, `software`, `software_version`, `os`, `hostname`,
`device_name`, `device_type`, `location`, `asset_id`, `role`, `service`,
`domain`, `fingerprint`, `user` (PII), `vlan`, `ip`, `mac`, `device_id`
(protocol-level device identifier, e.g. `bacnet:1234`).

Every frame also yields a `vendor` hint from the source MAC's OUI (IEEE
registry) unless the MAC is locally administered (randomised), which is
recorded as `mac_randomized`.

### 9.5 Per-protocol extraction (identity fields decoded by default)

| Protocol | Hints | Per-packet detail / transaction key |
|---|---|---|
| **LLDP** | chassis ID, port ID/description, system name → `hostname`, system description → `software` (raw), enabled capabilities → `device_type` (most specific wins), MAC chassis ID → `mac`, management address → `ip`. LLDP-MED inventory → `vendor`, `model`, `serial`, `hardware_version`, `firmware_version`, `software_version`, `asset_id`; LLDP-MED device class; 802.1 port VLAN → `vlan`. (PROFINET and Cisco org TLVs carry no identity and are ignored.) | — |
| **CDP** | device ID / system name → `hostname`, platform → `model` (and `vendor` Cisco when it says so), version banner → `software` plus the `Version x` token → `software_version`, capabilities → `device_type`, addresses → `ip`, native VLAN → `vlan`, location; VTP domain in detail | — |
| **DHCPv4** | chaddr is the subject (not the source MAC, which may be a relay). Client-sent options only: 12 and 81 FQDN → `hostname`, 60 vendor class → `software` (raw, e.g. `MSFT 5.0`, `android-dhcp-13`; no classification database), 124/125 enterprise number → `vendor` (IANA PEN), 55 parameter-request list → `fingerprint` (raw), ciaddr → `ip`; 77 user class in detail. ACK yiaddr binds IP ↔ MAC. Option 54 → `role=dhcp-server` for that IP | msg type; txn = xid + chaddr (global scope) |
| **DHCPv6** | DUID (Ethernet LLT/LL → subject MAC; EN → enterprise number → `vendor`), opt 16 vendor class → `vendor` (PEN) + `software`, 39 FQDN → `hostname`, ORO → `fingerprint`, 15 user class in detail; Reply IA_NA addresses → `ip`. Relay-forward/reply messages are unwrapped | msg type; txn = transaction ID + DUID |
| **DNS / mDNS / LLMNR** | unicast queried names (not reverse lookups) → `domain` (sender is the querier, low confidence); unicast responders → `role=dns-server`. mDNS and LLMNR answers describe the responder: A/AAAA/SRV/reverse-PTR names → `hostname` and `ip`, PTR service types → `service`, service instance names → `device_name`, TXT `model=`, `md=`, `ty=`, `mdl=`, `usb_MDL=` → `model`, `manufacturer=`, `mfg=`, `usb_MFG=` → `vendor`, `fn=` → `device_name` (covers `_device-info._tcp`) | qname/qtype/rcode; txn = ID (flow scope) |
| **RADIUS** | Calling-Station-Id (normalised MAC, or IP for VPN) is the subject, else a MAC-form User-Name (MAB); responses are attributed via the request with the same identifier in the flow. User-Name / EAP identity: `host/…` → `hostname`, MAC form → shown, anything else → `user` (PII, only with `--pii`). Framed-IP/IPv6-Address → `ip`; Tunnel-Private-Group-Id → `vlan`; NAS-Port-Type, Called-Station-Id SSID, EAP code/type, Acct-Status-Type in detail; Cisco AV-pairs from device sensor (`cdp-tlv=`, `lldp-tlv=`, `dhcp-option=`, `http-tlv=`, `device-platform=`, `device-platform-version=`, `device-type=`) re-mapped to the hints of those protocols. The binary TLV framing after `cdp-tlv=` etc. is decoded leniently (2-byte type + 2-byte length, or the protocol's native header) and has not yet been checked against a real NAS capture. The packet sender gets `role=radius-nas` plus NAS-Identifier / NAS-IP; the responder gets `role=radius-server`. User-Password, CHAP-Password, Tunnel-Password and MS-MPPE keys are never decoded or printed | code; txn = identifier + NAS endpoint; Accept/Reject/Challenge outcome |
| **BACnet** | I-Am: device instance → `device_id`, vendor ID → `vendor` (ASHRAE table), max APDU, segmentation. ReadProperty(-Multiple)-ACK (subject: responder) / WriteProperty (subject: target) on the device object: vendor-name (121) → `vendor`, vendor-identifier (120) → `vendor` (table), model-name (70) → `model`, firmware-revision (44) → `firmware_version`, application-software-version (12) → `software_version`, object-name (77) → `device_name`, location (58) → `location`, serial-number (372) → `serial`; description (28), protocol-revision (139) in detail. I-Have object names in detail. NPDU SNET/SADR: sender gets `role=bacnet-router`, device hints go to `Sub=bacnet:NET:ADDR`; Forwarded-NPDU: the originating B/IP address is the subject, the sender gets `role=bacnet-bbmd`; I-Am-Router-To-Network → `role=bacnet-router`. Confirmed-request senders → `bacnet-client`, responders → `bacnet-server`. Other objects' properties (present-value etc.) only with `--values`. Segmented messages: first segment only | BVLC function, NPDU network message, PDU type, service, invoke ID, object/property, error class/code; txn = invoke ID + remote network address (flow scope) |
| **Modbus/TCP** | Function 43/14 Read Device Identification: VendorName → `vendor`, ProductCode → `model`, MajorMinorRevision → `firmware_version`, ProductName / ModelName → `model`, UserApplicationName → `device_name` (low confidence); VendorUrl and private objects in detail. Function 17 Report Server ID: printable runs → `fingerprint` (`modbus-sid:…`). Unit IDs 1–247 → `Sub=modbus:N` (possibly a serial device behind a gateway); 0 and 255 → the TCP device itself. Roles `modbus-client` / `modbus-server` on the TCP endpoints; exception 10/11 → `modbus-gateway`. Request/response told apart by port 502, else flow direction | Function, unit, start address, quantity, exception; register/coil values only with `--values` (addressed via the matching request); further ADUs in a segment counted, not decoded; txn = transaction ID + unit (flow scope) |
| **HL7 v2 / MLLP** | Sender: MSH-3 sending application → `software`, MSH-4 facility → `device_name` (low confidence); receiver: MSH-5 → `software`, MSH-6 → `device_name` (lower). SFT-1 → `vendor`, SFT-2 → `software_version`, SFT-3 → `software`, SFT-4 binary ID in detail. EQU-1 and OBX-18 equipment instance identifiers → `device_name` (the EI rarely says whether it is a serial number, so it is not guessed). Non-ACK senders → `hl7-sender`, their peers → `hl7-receiver`. Delimiters from MSH-1/2, escapes `\F\ \S\ \T\ \R\ \E\`, MSH-18 `8859/1`. MLLP-framed, bare `MSH`, and continuation segments (delimiters remembered per flow; the cut-off first/last lines are dropped) are decoded. PID-3/PID-5 in detail only with `--pii`; observation values never | Message type^trigger, control ID, processing ID, version, charset, MSA code, segment list; txn = MSH-10 ↔ MSA-2 (flow scope) |
| **DICOM UL** | A-ASSOCIATE-RQ/AC: the sender's own AE title (calling in RQ, called in AC) → `device_name`, the peer's → peer `device_name` (lower); Implementation Class UID → `vendor` via the curated UID-root table (plus IANA PEN for `1.3.6.1.4.1.<PEN>`), or → `software` when the root is a toolkit (DCMTK, GDCM, pydicom, dcm4che: marked `toolkit` in the table); Implementation Version Name → `software_version`; proposed abstract syntaxes → `role=dicom-scu:<SOP class>`, accepted ones → acceptor `role=dicom-scp:<SOP class>` (16 per message). Presentation contexts and accepted transfer syntaxes kept per flow. User Identity: type only, content (may be a password) never read. P-DATA commands: DIMSE command, message ID, status, affected SOP class. C-STORE datasets from the storing side only (not C-FIND results): pattern scan (explicit or implicit VR LE per accepted transfer syntax; works on mid-PDU segments) for Modality → `device_type`, Manufacturer → `vendor`, Model → `model`, Device Serial Number → `serial`, Software Versions → `software_version`, Station Name → `device_name`, all at confidence 40 (the acquiring device, usually the sender); Institution in detail. A sender seen storing from more than one device gets `role=dicom-forwarder` and no further dataset hints; the inventory discards `dicom.dataset.*` hints of forwarders. Patient ID/name in detail only with `--pii` | PDU types, AE titles, contexts, commands (pending C-FIND/C-GET responses are not final), equipment; txn = association RQ ↔ AC/RJ, release RQ ↔ RP, message ID ↔ message ID being responded to (flow scope) |
| **TLS** | ClientHello: SNI → client `domain` (low confidence) and server `hostname`; NPF `tls/1` fingerprint string → client `fingerprint` (complete ClientHellos only; exempt from the 256-character value cap). ServerHello: server `service` from its port (443 `https`, 2762 `dicom-tls`, 2083 `radsec`, 853 `dot`, 6514 `syslog-tls`). TLS 1.0–1.2 Certificate messages (either direction; leaf only): SAN DNS names (4, no wildcards) → `hostname`; CN → `hostname` if it looks like a DNS name, else `device_name`; subject serialNumber → `serial` (not for EV certificates, where it is a company registration number); `vendor` = subject O of a self-signed certificate, or the issuer's O when the subject has a serialNumber (802.1AR IDevID-style manufacturer CA). TLS 1.3 certificates are encrypted and never seen. **Reassembly:** per direction, in-order segments only, at most 64 KiB, until ChangeCipherSpec or application data; record bodies are streamed into a handshake buffer so messages complete independently of record boundaries. A gap, a truncated frame or the limit ends it; the message in progress is decoded as far as it goes (`partial`, no fingerprint). Later segments are labelled `encrypted`. The fingerprint follows mercury's code (`src/libmerc/tls.h`), which differs from `doc/npf.md` in using ClientHello.legacy_version rather than the record version; mercury's QUIC transport-parameter encoding (extensions 0x0039/0xffa5) is not implemented because it does not occur over TCP | ClientHello version, SNI, ALPN, supported versions, cipher-suite count, fingerprint; ServerHello negotiated version (via supported_versions), cipher, ALPN, HelloRetryRequest; leaf subject, issuer, serialNumber, SANs, expiry, self-signed, chain length; plaintext alerts; txn = ClientHello ↔ ServerHello (outcome = version or `HelloRetryRequest`) or fatal alert (flow scope) |

### 9.6 Flows

- Key: ERSPAN session, VLAN, IP protocol, and the canonical (lower, higher)
  endpoint pair. DHCP transactions are matched globally by xid + client
  regardless of 5-tuple. L2 protocols (LLDP/CDP) produce no flows.
- Client = sender of the first SYN (TCP) or, failing that, the endpoint with
  the higher (ephemeral) port; ties go to the first sender seen.
- Per flow: first/last seen; packets and bytes per direction; TCP flags seen;
  handshake/close state; retransmission and out-of-order hints from per-direction
  sequence tracking; ERSPAN sequence gaps observed while the flow was active;
  application protocol, confidence and a protocol-specific summary (e.g.
  DICOM AE titles and command counts, HL7 message types, Modbus function
  histogram, DNS names queried); transactions matched/unanswered with
  response time min/avg/max.
- Lifecycle: TCP ends on RST, or FIN in both directions, or after 5 min idle.
  UDP ends after 60 s idle. Every flow still active is emitted as an update
  every 60 s. The table is capped at 100 000 flows; the least recently seen is
  evicted early and counted. Time follows packet timestamps (so offline files
  age correctly); live capture also advances on wall-clock ticks. All flows
  are flushed at session end.

### 9.7 Asset inventory

Observations are stored raw, keyed by the (MAC, IP, Sub) they describe —
frame sightings under the sender's MAC and IP, OUI results under the MAC
alone, hints under their subject — and resolved into assets when a snapshot
is taken. Every rule below is therefore applied retroactively: a MAC that
is classed as a router after its ninth address has not already absorbed the
hints of the devices behind it.

- Asset key: MAC address, plus `Sub` for devices behind a gateway (these are
  distinct assets linked to their gateway via `parent`). A gateway with
  exactly one Modbus sub-device and no `modbus-gateway` role is folded into a
  single asset: a native Modbus/TCP device answering on unit 1 is
  indistinguishable from a gateway with one serial device, and the former is
  far more common.
- Hints with source `dicom.dataset.*` are dropped for assets with
  `role=dicom-forwarder`: the equipment module describes the acquiring
  device, which a PACS is not.
- **Routers.** A MAC associated, as source or destination, with more than
  `router_ip_threshold` (default 8) distinct addresses is a router. IPv4
  addresses count individually, IPv6 addresses per /64 (rotating privacy
  addresses would otherwise make every long-lived host a router), and
  link-local addresses not at all. Destinations count so that one-way
  mirroring still detects the gateway. A router gets its own asset; the
  observations made through it, (router MAC, IP), become **IP-keyed** assets
  with `behind` set to the router MAC.
- **Bindings.** An IP-keyed observation joins a MAC-keyed asset when its IP
  is bound to that MAC: by an `ip` hint with a MAC subject (DHCP ACK yiaddr
  and ciaddr, DHCPv6 IA address, RADIUS Framed-IP, mDNS/LLMNR A records,
  LLDP/CDP management addresses), by ARP, or by direct L2 adjacency (the IP
  seen as the source address of a non-router MAC). Explicit bindings win
  over adjacency; the latest binding of an IP wins. A router's MAC can only
  claim an IP by link-layer evidence (ARP, LLDP, CDP): other `ip` hints carry
  the L2 sender as subject and would pull routed devices into the router.
  Observations with an IP but no MAC (e.g. a RADIUS Calling-Station-Id IP)
  resolve the same way, or stay IP-keyed.
- The source MAC's OUI vendor (confidence 30, source `oui`) or
  `mac_randomized=true` for locally administered MACs is recorded per frame
  against the MAC alone, never against routed IPs.
- Each field keeps every distinct observed value with its sources, highest
  confidence, count and first/last seen. The *best* value is the highest
  confidence, then the most recent.
- Assets also record IPs (seen as sender or via `ip` hints), protocols
  spoken (as sender), roles, VLANs, ERSPAN sessions and first/last seen.
  Multicast/broadcast MACs and unspecified, multicast or broadcast IPs are
  never subjects.
- **MAC exclusions.** A standalone text file lists MACs and prefixes whose
  devices are left out of the inventory (packets and flows are unaffected).
  One entry per line: a full MAC or one to six octets followed by `:*`
  (`ba:be:*`), case-insensitive, `-` accepted as separator, `#` comments; a
  lone `*` is rejected. Default location `<user config dir>/erspan/mac-exclude.txt`
  (under sudo, the invoking user's, and files it creates are owned by that
  user); `analysis.mac_exclude_file` or `--mac-exclude` override it. It is
  created at the first receive session from a seed (`ba:be:*`) and read at
  every session start; invalid lines become receiver warnings. Edits through
  the engine (TUI) re-read the file first, keep comments and order, save
  atomically and apply at once. Exclusion **drops**: adding an entry purges
  what is stored about matching MACs (their MAC-keyed observations and IP
  bindings) and ignores them from then on; removing it restores nothing
  until the device is seen again. The exception is a MAC classed as a
  router: its (MAC, IP) observations are kept, because they describe the
  devices behind it, which stay in the inventory as IP-keyed assets
  (observations made through it before it reached the router threshold
  were already dropped). Sub-devices behind an excluded gateway go with it.
- Bounded memory: at most 100 000 observation keys (further ones are dropped
  and counted) and 64 distinct values per field per key.
- Inventory lives in memory and is exported as JSON (snapshot on demand and at
  exit). Persistent storage is deferred to the web UI work.

### 9.8 Reference data

Embedded compressed snapshots, each overridable from a directory
(`analysis.refdata_dir`) and refreshable with `task update-db`:

| Table | Source | Used by |
|---|---|---|
| OUI (MA-L, MA-M, MA-S) | IEEE registration authority CSVs | every frame |
| Enterprise numbers (PEN) | IANA `enterprise-numbers` | DHCP 124/125, DHCPv6 DUID-EN/vendor class, DICOM `1.3.6.1.4.1.` UID roots |
| BACnet vendor IDs | ASHRAE assigned vendor ID list | BACnet I-Am / vendor-identifier |
| DICOM implementation UID roots | curated in-repo list (vendor org roots) | DICOM Implementation Class UID |

### 9.9 Configuration

```yaml
analysis:
  enabled: true
  sniff: true          # content heuristics beyond configured ports
  pii: false           # patient identifiers (DICOM/HL7), RADIUS user names, EAP identities
  values: false        # bulk process values (Modbus registers/coils, BACnet present-value)
  ports: {}            # e.g. {dicom: [104, 4242], hl7: [2575, 6661]}; omitted protocols use defaults
  tcp_idle: 5m
  udp_idle: 60s
  active_timeout: 60s
  max_flows: 100000
  router_ip_threshold: 8
  refdata_dir: ""
  mac_exclude_file: "" # "" = <user config dir>/erspan/mac-exclude.txt (§9.7)
```

CLI (`recv`): `--output packets,flows,assets` (default `packets`), `--app
LIST` (only these protocols in packet/flow output), `--pii`, `--values`,
`--no-analysis`, `--no-sniff`, `--port proto=p1,p2` (repeatable),
`--mac-exclude FILE` (§9.7), `--assets FILE` (JSON inventory snapshot written at exit), `--flows FILE`
(flow records as JSON lines). With `--json`, every line has a `kind` field:
`packet`, `flow` or `asset`. Text output uses columns for packets,
`FLOW …` lines for flows, and an asset table at exit.

`--app` filters stdout only (packets without a decoded protocol are hidden
by it); the `--flows` and `--assets` files are always complete. The first
`--port` for a protocol replaces its default (or config-file) ports, later
ones for the same protocol add to them; unknown protocol names are rejected
at parse time. `--output flows/assets`, `--app`, `--assets` and `--flows`
are errors with `--no-analysis`.

New packet-log columns: `app` (protocol) and `info` (one-line summary).

### 9.10 UI and engine

- Engine events gain the `flow` kind (flow records as they are emitted:
  periodic updates and ends). The Manager adds `Flows(limit)` (active flows,
  most recent first) and `Assets()` (resolved inventory of the current or
  last receive session) snapshot queries. Assets are polled, not pushed: an
  `asset` event stream needs change tracking in the inventory and is
  deferred to the web UI work. All new types are JSON-tagged for the web UI.
- TUI: the bottom pane has tabs **Packets | Flows | Assets** (`1`/`2`/`3`).
  `enter` on an asset opens a detail view listing every field, value, source
  and confidence. `/` filters by protocol.

### 9.11 Testing

- Per parser: crafted packets checked against tshark's dissector (the
  conformance oracle, run with the relevant decode-as/port preferences), plus
  truncation, partial-PDU, garbage and fuzz-style "never panic" tests.
- Registry: failover order, stickiness, re-detection, port overrides.
- Flows: lifecycle, direction inference, timeouts, eviction, transaction matching.
- Assets: subject resolution, router detection, merging, best-value selection.
- End-to-end: crafted multi-protocol pcap → `recv --read` → expected assets
  (CLI and TUI tests).
- Live (Linux suite): `test/integration/plant_test.go` writes an inner capture
  containing LLDP, DNS, a Modbus 43/14 exchange, HL7/MLLP, and a real
  `crypto/tls` TLS 1.2 handshake with a self-signed certificate. Go's
  post-quantum key share makes the ClientHello span two segments. The TCP
  conversations have proper handshakes and sequence numbers. The capture is
  replayed with `send --read` across the veth topology into
  `recv --json --output packets,flows,assets --flows --assets`. The suite
  checks the frame counts, the per-protocol packet identification, TLS
  reassembly (SNI), one ended flow per protocol on stdout and in the flows
  file, and the inventory: LLDP hostname, Modbus model/firmware, TLS
  SAN/SNI hostname, self-signed-O vendor and client fingerprint, HL7
  software and roles, and DNS server role. Without `ERSPAN_PLANT_PCAP` the
  generator runs as an ordinary test: it writes to a temp dir and checks
  every protocol dissects in tshark.

## 10. Out of scope (for now)

ERSPAN Type I and Type III, RSPAN, multiple interfaces/destinations per run,
rate limiting and sampling, encryption, timed (realtime) pcap replay.
Active probing of any kind. TCP stream reassembly (beyond the TLS handshake)
and reassembly of fragmented *inner* (mirrored) IP packets. DHCP fingerprint classification
(raw fingerprints only). Persistent asset storage.
Web UI is deferred but designed for (§7, §9.10).

**TLS inference via mercury (future).** The `tls` parser emits
mercury-compatible `tls/1` fingerprints but does no classification. Two ways
to add mercury's process / OS / malware inference later:

- **B — libmerc in-process**, behind a `-tags libmerc` build. A cgo binding
  to `mercury_packet_processor_get_analysis_context` (inner Ethernet frames)
  or `…_fdc` (payload + flow key), reading the fingerprint, server name,
  process, OS and malware results into hints. Costs: C++17, OpenSSL and zlib
  in the build, cgo cross-compilation (Apple Silicon support is
  experimental), and a crash in C++ takes the receiver down.
- **C — mercury as a sidecar process**, fed the decapsulated inner frames
  (`recv --write` to a FIFO) with its JSON output ingested as hints and
  correlated by 5-tuple and time. Process isolation and no cgo, at the cost
  of a second process to deploy and supervise.

Both depend on a full mercury resource archive (fingerprint database and
classifier); the public repository ships only a small test archive. Its
coverage of embedded medical and OT TLS stacks is unknown, so it has to be
evaluated against real captures before choosing either.
