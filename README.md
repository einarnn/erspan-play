# erspan

Capture L2 frames from a NIC and ship them as Cisco-compatible **ERSPAN Type II**
(GRE) to an IPv4 or IPv6 collector, or be the collector: decapsulate ERSPAN
and log what's inside. One binary, Linux and macOS, with a TUI and a headless CLI.

- Design: [SPECIFICATION.md](SPECIFICATION.md)
- Build history and decisions: [PLAN.md](PLAN.md)

## Build

Requirements:
- Go ≥ 1.26
- libpcap headers:
  - Debian/Ubuntu: `libpcap-dev`
  - Fedora/RHEL: `libpcap-devel`
  - macOS: ships with the Xcode command-line tools

```sh
task build        # -> bin/erspan   (Task: https://taskfile.dev, `brew install go-task`)
task test         # go vet + unit/conformance tests (tshark used if installed)
```

The build uses cgo (libpcap), so build Linux binaries on Linux or in a
container. Cross-compiling from macOS won't work out of the box.

## Privileges

| Operation | Linux | macOS |
|---|---|---|
| `send` (live or `--read`) | root, or `sudo setcap cap_net_raw,cap_net_admin+eip bin/erspan` | root (raw sockets) |
| `recv` live | same as above | root, or BPF access (Wireshark's ChmodBPF) |
| `recv --read file` | none | none |

Permission failures come back with a hint telling you what to do.

## Quick start

```sh
# Mirror everything on eth0 to a collector, ERSPAN session 10
sudo bin/erspan send -i eth0 -d 192.0.2.50 --session-id 10

# Only mirror HTTPS, to an IPv6 collector, fragmenting instead of truncating jumbo frames
sudo bin/erspan send -i eth0 -d 2001:db8::50 -f 'tcp port 443' --oversize fragment

# Replay a capture as ERSPAN
sudo bin/erspan send -r trace.pcap -d collector.example.net -4

# Be the collector: log decapsulated frames, keep them in a pcap
sudo bin/erspan recv -i eth0 -w mirrored.pcap

# Only session 10 from one sender, as JSON lines
sudo bin/erspan recv -i eth0 --session-id 10 --from 192.0.2.1 --json

# Analyse an existing ERSPAN capture offline (no privileges)
bin/erspan recv -r erspan-traffic.pcap --columns time,seq,src_ip,dst_ip,protocol,tcp_flags

# Protocol analysis (on by default): packets with decoded protocol + summary,
# flow records, and an asset table at exit
bin/erspan recv -r erspan-traffic.pcap --output packets,flows,assets --columns time,src_ip,dst_ip,app,info

# Only Modbus and DICOM on stdout; the complete inventory and flows to files
bin/erspan recv -r erspan-traffic.pcap --app modbus,dicom --assets assets.json --flows flows.jsonl

# DICOM on an extra port, patient identifiers decoded, JSON lines with "kind"
sudo bin/erspan recv -i eth0 --port dicom=104,4242 --pii --json --output packets,assets

bin/erspan ifaces   # list capture interfaces with MTU and addresses
bin/erspan          # TUI
```

Headless runs print periodic statistics to stderr (`--stats-interval`, default
5s, 0 = only at exit), stop cleanly on Ctrl-C/SIGTERM or at end of file, and
print final statistics. Exit code 1 means the session failed to start or died.

## TUI

```sh
sudo bin/erspan            # or: sudo bin/erspan tui -c my.yaml
task tui:recv IFACE=en0     # build, then start the TUI in receive mode (sudo; NOSUDO=1, CONFIG=my.yaml)
```

```
 erspan  RECV  ● running  up 2m3s
╭ Config ─────────────────────╮╭ Stats ─────────────────────────────╮
│ Interface     en0           ││ received        10422              │
│ Session ID    any           ││ decoded         10422              │
│ ...                         ││ rate            812 pps  6.1 Mb/s  │
╰─────────────────────────────╯╰────────────────────────────────────╯
╭───────────────────────────────────────────────────────────────────╮
│ 1 Packets 2 Flows 3 Assets  3 assets — enter for details          │
│ ASSET              VENDOR              MODEL         NAME  ...    │
│ 00:80:f4:00:00:02  Schneider Electric  BMX P34 2020  -     ...    │
╰───────────────────────────────────────────────────────────────────╯
```

| Key | Action |
|---|---|
| `s` | start / stop the session |
| `m` | toggle send / recv mode (when stopped) |
| `↑`/`↓` (`k`/`j`) | move through config fields (or scroll the log when it has focus) |
| `enter` | edit a text/number field, cycle an option, toggle a checkbox, open the interface picker |
| `space` | cycle option / toggle checkbox |
| `backspace` | clear a text field |
| `i` | interface picker (`e` in the picker to type a name) |
| `tab` | switch focus between config and the bottom pane (recv) |
| `1` / `2` / `3` | recv bottom pane: Packets / Flows / Assets (and focus it) |
| `/` | filter all three tabs by protocol (`modbus,dicom`; empty clears) |
| `enter` (Assets tab) | asset detail: every field, value, confidence, count and source; `esc` closes |
| `x` (Assets tab) | exclude the selected asset's MAC from the inventory (pre-filled: confirm, or trim to a prefix like `00:80:f4:*`) |
| `X` | MAC exclusion list: `a` add, `enter` edit, `d` delete, `E` open in `$VISUAL`/`$EDITOR` |
| `p` | pause / follow the packet log; `pgup`/`pgdn`/`home`/`end` scroll; `end` resumes follow |
| `c` | choose packet-log columns |
| `ctrl+s` / `ctrl+o` | save / load the YAML config |
| `q`, `ctrl+c` | quit (stops the session) |

Config is editable only while stopped. Setting an interface clears "read file"
and vice versa, because the two are mutually exclusive. The packet log keeps
the last 10,000 records. If the UI can't keep up at high packet rates, records
are dropped from the log (counted as `log dropped`), but never from the data
path or the `--write` pcap.

The Flows tab shows active flows (most recent first) followed by the last
2,000 ended ones; the Assets tab shows the inventory, which stays browsable
after a session stops (e.g. after reading a file). Both refresh once a
second while visible.

On a wider terminal, the text columns (addresses, INFO, client/server,
vendor, model, name, IPs, protocols, roles, sources) widen. Each one grows
only as far as the longest value it has shown this session, up to a cap
(e.g. 39 for an IP address), and never shrinks back. That stops IPv4
addresses from taking room that INFO could use, and keeps a following log
from jittering. Whatever is left over goes to the last column.

## Protocol analysis and asset inventory

`recv` decodes the mirrored traffic and builds an inventory of the devices
it sees: make, model, firmware, serial, name and role. It is entirely
passive and never sends a packet. Details are in
[SPECIFICATION.md §9](SPECIFICATION.md#9-protocol-analysis-and-passive-asset-identification).

| Protocol | Default ports | Typical yield |
|---|---|---|
| LLDP / LLDP-MED, CDP | (L2) | hostname, model, serial, firmware, management IP |
| DHCPv4 / DHCPv6 | 67/68, 546/547 | hostname, vendor class, raw option fingerprint, IP ↔ MAC binding |
| DNS / mDNS / LLMNR | 53, 5353, 5355 | queried domains, mDNS device names and TXT model/vendor |
| RADIUS | 1812/1813, 1645/1646, 3799 | endpoint MAC ↔ IP/VLAN, NAS identity, Cisco device-sensor TLVs |
| BACnet/IP | 47808–47823 | vendor, model, firmware, device instance, router/BBMD roles |
| Modbus/TCP | 502 | Read Device Identification (vendor, product code, revision) |
| HL7 v2 / MLLP | 2575 | sending/receiving application, software vendor/version, equipment IDs |
| DICOM UL | 104, 11112 | AE titles, implementation vendor/version, SOP-class roles, modality equipment |
| TLS | 443, 2762, 2083, 853, 6514 | SNI, certificate names/vendor/serial, mercury-compatible `tls/1` fingerprint |

Ports only decide which parser is tried first. Content sniffing finds the
protocols on other ports too (`--no-sniff` turns it off). `--port` changes
a protocol's ports.

Things to know:
- **Best effort, one frame at a time.** There's no TCP stream reassembly,
  except for the plaintext TLS handshake. PDUs that are cut off are decoded as
  far as they go and marked `partial`.
- **Private by default.** Patient identifiers (DICOM/HL7), RADIUS user names
  and EAP identities are decoded only with `--pii`. Bulk process values
  (Modbus registers, BACnet present-value) are decoded only with `--values`.
  Passwords and keys are never decoded.
- **Evidence, not verdicts.** Every asset field keeps all observed values,
  with their sources, confidence, count and first/last seen. The table and
  the TUI show the best one: highest confidence first, then the most recent.
- **Routers.** A MAC with more than `router_ip_threshold` addresses (default
  8) is a router. Devices seen through it become IP-keyed assets, unless
  DHCP, ARP or similar evidence binds their IP to a MAC.
- **MAC exclusions.** The devices in a plain-text list of MACs and prefixes
  are left out of the inventory; their packets and flows still show. The
  file is `mac-exclude.txt` in your config dir (macOS: `~/Library/Application
  Support/erspan/`, Linux: `~/.config/erspan/`; under sudo still yours). It
  is created with `ba:be:*` on the first `recv`. Override it with
  `--mac-exclude FILE` or `analysis.mac_exclude_file`. Exclusion drops data:
  removing an entry doesn't bring anything back until the device is seen
  again. If you exclude a router's MAC, the devices behind it are kept.
- **Reference data.** The OUI, IANA PEN and BACnet vendor tables are embedded.
  Refresh them with `task update-db`, or point `analysis.refdata_dir` at your
  own copies.

Output selection: `--output packets,flows,assets` chooses what goes to stdout.
`--app modbus,dicom` limits packet and flow output to those protocols. The
`--assets FILE` (JSON at exit) and `--flows FILE` (JSON lines) files are
always complete. With `--json`, each line carries `"kind": "packet" | "flow" | "asset"`.

## Configuration file

Every TUI/CLI option lives in one YAML file. CLI flags override values
loaded with `-c`. Unknown keys are rejected, so typos don't pass silently.

```yaml
mode: send            # send | recv
send:
  interface: eth0     # or read_file: trace.pcap
  read_file: ""
  destination: 192.0.2.50
  family: ""          # "" | "4" | "6" (for hostnames)
  source: ""          # tunnel source; "" = routing decides
  session_id: 10      # 0-1023
  index: 0            # ERSPAN port index, 0-1048575
  filter: ""          # BPF
  snaplen: 65535
  promiscuous: true
  oversize: truncate  # truncate | fragment
  mtu: 0              # 0 = egress interface MTU
recv:
  interface: ""       # "" = "any" on Linux; required on macOS
  read_file: ""
  session_id: -1      # -1 = any
  from: ""            # outer source filter
  write_file: ""      # pcap of decapsulated frames
ui:
  columns: [time, session_id, src_mac, dst_mac, src_ip, src_port, dst_ip, dst_port, protocol, length]
```

Available columns: `time outer_src outer_dst session_id seq vlan cos truncated
src_mac dst_mac ethertype src_ip src_port dst_ip dst_port protocol tcp_flags icmp length`.

## How it behaves (read this before you file a bug)

**Wire format.** Each packet is outer IPv4/IPv6 (proto 47) → GRE with the S
bit set (`0x1000`), protocol `0x88BE`, and a 32-bit sequence number → the
8-byte ERSPAN II header → the original frame. Overhead is 36 bytes over IPv4
and 56 over IPv6. VLAN/COS come from the frame's outer 802.1Q tag. If the
frame is tagged, `En=3` (tag preserved), otherwise `En=0`. Wireshark decodes
every field as `erspan.*`, and the test suite checks this against tshark.

**Feedback loop.** When ERSPAN leaves through the interface you're capturing
on, the sender would capture its own output forever. `send` always ANDs
`not (ip[6] proto 47 and dst host <dest>)` onto your filter. The effective
filter is printed at start-up.

**Oversized frames.**
- `truncate` (default): frames are cut to `MTU − outer header − 16` and the T
  bit is set. This matches what Cisco does.
- `fragment`: frames go out whole and the kernel fragments the outer packet.
  `recv` reassembles IPv4 and IPv6 fragments. Many real collectors (including
  Cisco) won't, so only use this towards collectors you control.

`--mtu` overrides the discovered egress MTU (useful when the path MTU is smaller).

**Offloads.** With GRO/LRO/TSO enabled, libpcap on Linux sees coalesced
"super-frames" up to 64 KB, not what was on the wire. If you want a
faithful mirror, turn them off on the capture interface:

```sh
sudo ethtool -K eth0 gro off lro off tso off gso off
```

**Collector-side ICMP.** A Linux host that doesn't have `ip_gre` loaded
answers every GRE packet with ICMP protocol-unreachable. Live `recv` holds
(and drains) raw GRE sockets to suppress this. If it can't open them, it
prints a warning and carries on.

**Sequence tracking.** `recv` tracks the GRE sequence per (outer source,
session). Forward jumps count as `seq lost` and backward/duplicate numbers as
`seq reordered`. The sender advances the sequence even when a send fails, so
local send errors show up as loss at the collector.

**Interfaces.** `send` needs an Ethernet capture interface. macOS `lo0` and
Linux `any` are rejected, because ERSPAN carries Ethernet frames. `recv`
accepts Ethernet, loopback (`lo0`), `any` and raw-IP link types.

## Interop with Cisco (untested)

There's no Cisco device in the test loop yet, so the following is the expected
IOS-XE configuration, not a verified one.

Cisco receiving from `erspan send -d 192.0.2.10 --session-id 1`:

```
monitor session 10 type erspan-destination
 destination interface GigabitEthernet1/0/2
 source
  erspan-id 1
  ip address 192.0.2.10
 no shutdown
```

Cisco sending to `erspan recv` on 192.0.2.20:

```
monitor session 1 type erspan-source
 source interface GigabitEthernet1/0/1 both
 destination
  erspan-id 1
  ip address 192.0.2.20
  origin ip address 192.0.2.1
 no shutdown
```

## Testing

```sh
task test                                   # unit + tshark conformance + offline end-to-end
PODMAN_CONNECTION=<rootful-connection> task integration   # Linux live suite (privileged container)
ENGINE=docker task integration
task build && sudo test/integration/macos-smoke.sh [iface] # macOS live smoke test
```

The Linux suite builds a veth pair across two network namespaces, then sends
ERSPAN back out of the captured interface. It covers IPv4/IPv6 × truncate/fragment
and the `any` interface. It asserts sent == decoded, no feedback loop, correct
truncation and reassembly, ICMP/TCP/UDP extraction, and that no ICMP
protocol-unreachable leaves the collector. It then replays a crafted
multi-protocol capture through the tunnel and checks the analysis end to
end: packets, flows, and the resulting inventory (`--json`, `--flows`,
`--assets`). The capture contains LLDP, DNS, a Modbus device-ID exchange,
HL7, and a real `crypto/tls` TLS 1.2 handshake whose ClientHello spans two
segments. Its generator is `test/integration/plant_test.go`.

## Architecture

```
cmd/erspan          CLI (flags, headless runner) → TUI
internal/engine     Manager: the only API front-ends use (config, start/stop, status, event fan-out)
internal/tui        Bubble Tea v2 client of engine.Manager
internal/sender     capture → encap → transmit
internal/receiver   capture → reassembly → decap → records / pcap → analysis
internal/analysis   flow table, parser registry, per-protocol parsers (parsers/*)
internal/assets     asset inventory: raw observations resolved into assets on snapshot
internal/refdata    embedded OUI / PEN / BACnet / DICOM reference tables
internal/capture    libpcap sources, BPF, interface listing
internal/transport  raw GRE sockets, route/MTU discovery
internal/erspan     GRE + ERSPAN II codec
internal/config     config types, validation, YAML
```

The planned web UI will be another client of `engine.Manager`, whose
`Status`, `Event` and `Record` types are already JSON-tagged. Nothing below
the engine needs to change.

## Limitations

ERSPAN Type II only: no Type I or Type III, and no RSPAN. One interface and
one destination per run. No rate limiting or sampling yet. pcap replay runs as
fast as possible rather than at the original timing.

## License

MIT — see [LICENSE](LICENSE).
