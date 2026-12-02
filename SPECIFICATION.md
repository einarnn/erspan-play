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
`-w/--write FILE`, `--json`.

Headless runs stop cleanly on SIGINT/SIGTERM (and at EOF for file sources),
printing final statistics. Exit code non-zero on startup failure.

### 6.2 TUI

Single-screen app with panes:

- **Header** — mode (send/recv), state (stopped/running/error), key hints.
- **Config pane** — editable form of every option for the current mode;
  interface field has a picker populated from the interface list.
- **Stats pane** — live counters and rates, refreshed ~4×/s.
- **Packet log** (recv) — scrolling table of Records, ring buffer of the last
  10 000, follow/pause, column visibility toggles.
- **Status line** — last error / informational message.

Key bindings (indicative): `tab` cycle focus, `m` toggle mode (when stopped),
`s` start/stop, `c` column chooser, `p` pause/follow log, `i` interface picker,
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
- **Live integration, Linux** (privileged container): veth pair + netns traffic
  (ICMP/TCP/UDP, tagged and untagged), sender → `127.0.0.1` and `::1`, receiver on
  `lo`, both oversize modes, feedback-loop exclusion verified.
- **Live smoke, macOS** (manual `sudo` run by the user, scripted).
- **TUI**: model-level unit tests (key handling, state transitions) against a fake manager.

## 9. Out of scope (for now)

ERSPAN Type I and Type III, RSPAN, multiple interfaces/destinations per run,
rate limiting and sampling, encryption, timed (realtime) pcap replay.
Web UI is deferred but designed for (§7).
