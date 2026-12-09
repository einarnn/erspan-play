# Implementation Plan

Each step ends with passing tests and a commit. `task test` = `go vet ./... && go test ./...` (Taskfile.yaml; was a Makefile until step 20).

| # | Step | Verification | Status |
|---|---|---|---|
| 0 | Docs: SPECIFICATION, PLAN, README skeleton, LICENSE, .gitignore | Review | ☑ |
| 1 | Go module scaffold, Makefile, `internal/erspan` GRE + ERSPAN II codec | Golden-byte + round-trip unit tests; tshark conformance test | ☑ |
| 2 | `internal/config`: types, defaults, validation, YAML load/save | Unit tests: validation matrix, YAML round-trip | ☑ |
| 3 | `internal/capture`: live/offline pcap sources, BPF composition (feedback exclusion), link-type checks, interface listing | Unit tests for BPF strings (compiled against an offline handle); offline source over generated fixtures | ☑ |
| 4 | `internal/transport`: raw-socket GRE v4/v6, per-OS oversize sockopts, MTU discovery | Unit tests for MTU/maxInner maths; root-only test skipped otherwise | ☑ |
| 5 | `internal/sender`: pipeline, truncation, seq, VLAN/COS/En, stats | Fake transport → pcap → tshark asserts all fields; truncation + T bit tests | ☑ |
| 6 | `internal/receiver`: decap, IPv4/IPv6 reassembly, filters, seq tracking, Record extraction, pcap writer | Unit tests per feature; offline end-to-end sender→pcap→receiver | ☑ |
| 7 | `internal/engine` Manager + `cmd/erspan` headless CLI (`send`, `recv`, `ifaces`, `version`) | Manager lifecycle/fan-out tests with fakes; CLI flag/config merge tests | ☑ |
| 8 | Linux live integration in privileged container; macOS sudo smoke script | `task integration` passes in container; macOS script run by user | ☑ |
| 9 | `internal/tui`: config form, interface picker, stats, packet log, columns, save/load | Model unit tests; manual run | ☑ |
| 10 | README completion, final polish | Full test suite green; README walkthrough reproduced | ☑ |

## Notes / decisions log

- Module path is `erspan-generator` until a remote exists; rename with
  `go mod edit -module <path>` plus an import rewrite.
- Receive uses libpcap, not the raw socket, for interface selection, timestamp
  fidelity and a single code path shared with offline files. Consequence: we
  reassemble IP fragments ourselves (needed for `--oversize fragment`).
- Future web UI attaches to `engine.Manager`; no UI code is allowed below `internal/engine`.
- Do not use `pcap.CompileBPFFilter` (gopacket v1.8.1): it closes a
  `pcap_open_dead` handle through `pcap_breakloop`, which segfaults on macOS
  libpcap. Compile filters against real (offline/live) handles instead.
- Linux raw sockets only count as a delivery (suppressing ICMP
  protocol-unreachable) when the packet is actually queued, so the receiver's
  suppression sockets must be drained. Found by the live integration test on
  kernel 7.2.

## Phase 2 — protocol analysis and passive asset identification (SPECIFICATION §9)

| # | Step | Verification | Status |
|---|---|---|---|
| 11 | `internal/analysis` core: packet context, Result/Hint/Txn types, Parser interface, registry with port/sniff ordering, failover and stickiness; `analysis` config section; `Record.app`/`info` plumbing in receiver | Registry unit tests with fake parsers (order, failover, sticky, re-detect, port overrides); config tests | ☑ |
| 12 | Flow table: keys, direction inference, TCP state, retrans/out-of-order hints, timeouts, active updates, eviction, transaction matching + RTT, flow records | Unit tests over synthetic packet sequences incl. timeouts and eviction | ☑ |
| 13 | `internal/refdata`: embedded OUI, IANA PEN, BACnet vendor IDs, DICOM UID roots; override dir; `task update-db` | Lookup tests; snapshot sizes sane | ☑ |
| 14 | gopacket-backed parsers: LLDP (+MED/802.1), CDP, DHCPv4/v6, DNS/mDNS/LLMNR (+DNS over TCP), RADIUS (+Cisco device-sensor AV-pairs) | Per-parser tests on crafted packets cross-checked with tshark | ☑ |
| 15 | BACnet/IP + BACnet/Ethernet parser (BVLC/NPDU/APDU, I-Am, ReadProperty(-Multiple)/WriteProperty device-object properties) | tshark-checked crafted packets; truncation/garbage | ☑ |
| 16 | Modbus/TCP parser (MBAP, functions, exceptions, 43/14 device identification, 17 report server ID) | tshark-checked; multi-ADU segments | ☑ |
| 17 | HL7 v2 / MLLP parser (MSH, SFT, EQU, OBX-18, MSA; PII gating) | tshark-checked; partial messages; custom separators | ☑ |
| 18 | DICOM UL parser (A-ASSOCIATE/RELEASE/ABORT, P-DATA, DIMSE commands, per-flow transfer syntax, dataset tag scan; PII gating) | tshark-checked; tags straddling segments; explicit/implicit VR | ☑ |
| 19 | TLS handshake parser: ClientHello SNI/ALPN + NPF `tls/1` fingerprint, ServerHello version/cipher, TLS ≤1.2 certificate hints, bounded handshake reassembly | Unit tests; tshark-checked; NPF encodings checked against the spec's mercury examples; fuzzed | ☑ |
| 20 | `internal/assets`: inventory, subject resolution, router detection, IP↔MAC merging, best-value selection, snapshot | Unit tests; receiver end-to-end; race | ☑ |
| 21 | Engine + headless CLI: flow/asset events and queries, `--output`, `--app`, `--pii`, `--values`, `--port`, `--assets`, `--flows`, `kind` in JSON | CLI tests; offline multi-protocol pcap end-to-end | ☑ |
| 22 | TUI: Packets/Flows/Assets tabs, asset detail, protocol filter | Model tests; render-fit tests; manual run | ☑ (manual run pending) |
| 23 | Docs (README, spec touch-ups) and Linux live suite extension (replay crafted multi-protocol pcap through the veth topology) | `task test`, `task integration` | ☑ |

Phase 2 notes:

- Step 14: LLDP and CDP have no `DecodeFromBytes` in gopacket, so they are
  decoded with `gopacket.NewPacket` on the L2 payload; both add their info
  layer before decoding TLVs, so a malformed optional TLV keeps the earlier
  ones. RADIUS attributes are walked by hand (truncation, never copying
  password attributes). Responses must not set `Tags` for their outcome: the
  flow table already counts `Txn.Outcome`.
- The Cisco device-sensor AV-pair TLV framing is decoded leniently from
  memory of IOS output and is unverified against a real NAS capture; check it
  when one is available.
- tshark field gotchas: CDP addresses are `cdp.nrgyz.ip_address`; RADIUS
  Framed-IP is `radius.Framed-IP-Address` (the underscore variant stays empty).
- Step 15: BACnet tags, NPDU and services are hand-decoded and fuzzed
  (`go test -fuzz FuzzParse ./internal/analysis/parsers/bacnet/`). Routed
  devices introduced `AssetRef.Sub`; step 20 must key assets by MAC/IP + Sub.
  BACnet/IPv6 (BVLC type 0x82) and BACnet/SC are not decoded.
- Step 16: Modbus unit IDs 1-247 always map to `Sub=modbus:N`; the
  ambiguity (native device on unit 1 vs. gateway with one serial device) is
  resolved in step 20 by folding a lone Modbus sub-device into its parent
  unless the parent has `role=modbus-gateway`. Fuzzed like BACnet.
- Step 17: HL7 continuation segments are decoded per segment using the
  delimiters remembered from the flow's last MSH; partial lines at segment
  boundaries are dropped rather than half-parsed. PRT (v2.7+ device
  participation) is not decoded yet.
- Step 18: DICOM dataset attributes describe the acquiring device; senders
  storing from more than one device are marked `dicom-forwarder` (step 20
  must drop their `dicom.dataset.*` hints). Mid-PDU segments of a known
  association are accepted and pattern-scanned so large transfers don't
  break stickiness. tshark only decodes P-DATA within a seen association
  with consistent TCP sequence numbers, and shows dataset tags as text
  items, not fields: the test compares against `tshark -V`. Deflated and
  big-endian datasets are not scanned.
- Step 19: TLS is the one parser that reassembles (bounded, handshake only):
  ClientHellos with post-quantum key shares exceed one segment and Chrome
  shuffles extensions, so SNI and the fingerprint would otherwise be lost
  exactly where they matter. The `tls/1` string follows mercury's code, not
  `doc/npf.md` (legacy_version vs. record version). It has been checked
  against the hand-derived rules and the per-extension examples in the NPF
  spec, **not yet against a mercury binary**: run mercury on
  a pcap from `TestSplitClientHello`/`TestFingerprint` and compare before
  relying on fingerprint matching against mercury's database. The
  certificate vendor/serial heuristics (self-signed O, IDevID issuer O, EV
  exclusion) are unvalidated against real device certificates. Fuzzed as a
  two-segment flow.
- Step 20: assets are resolved at snapshot time from raw (MAC, IP, Sub)
  observations, so router reclassification, late DHCP bindings, the Modbus
  fold and the forwarder rule apply retroactively. Deviations from the
  original §9.7 wording, now in the spec: router detection counts IPv6 per
  /64 and ignores link-local (privacy addresses), counts destination as well
  as source addresses (one-way mirroring), and router MACs only take
  bindings from ARP/LLDP/CDP. Snapshot cost is O(observations) per call:
  fine for an inventory of thousands polled every second or two; if the TUI
  (step 22) polls a large inventory faster, cache the snapshot per change
  generation. The receiver owns the inventory (`Receiver.Assets()`); engine
  events/queries and JSON export are step 21.
- Step 21: assets are a Manager query (`Assets()`), not an event stream;
  pushing asset changes needs change tracking in the inventory and is left
  for the web UI. The headless CLI reads the inventory once at exit, so it
  cannot lose assets to a full event channel (packets and flows still can,
  counted as `log-dropped`). `--app` filters stdout only; the `--flows`
  and `--assets` files are complete.
- Step 22: the Controller interface gained `Flows`/`Assets`. Flows and
  Assets are polled (≤ 1/s, visible tab only); ended flows come from flow
  events so they don't vanish at end. Rendering was checked by dumping the
  views as text; a live manual run (`task tui:recv`) is still to be done.
  At 40 rows the Stats pane leaves the bottom pane only a few rows: if that
  is annoying in practice, collapse the top panes when the bottom pane has
  focus.
- Step 23: the live replay's generator is a Go test (`test/integration/plant_test.go`,
  `ERSPAN_PLANT_PCAP=path`) so it reuses `testutil` and runs a real
  `crypto/tls` handshake (TLS 1.2 forced so the certificate is visible) over
  `net.Pipe`; segments are ≤ 1000 bytes so nothing is truncated on the veth.
  Go's default X25519MLKEM768 key share makes the ClientHello ~1.5 KB, so
  the live run also covers TLS reassembly across segments. Expectations were
  first validated offline (ERSPAN-wrapped copy → `recv -r`) before the
  container run. Spec §8's Linux bullet was stale (it described a loopback
  topology that was replaced by veth/netns in phase 1) and was corrected.
- After phase 2: MAC exclusion list (`internal/macfilter`, SPECIFICATION
  §9.7). The engine owns the file; its default path is injected by the
  front-ends (`SetMACExcludeDefault`) rather than defaulted in config, so
  tests and library users never read or create the user's real file, and a
  TUI config save does not pin the absolute path into the YAML. Exclusion
  drops rather than hides (user's choice); a router MAC keeps its (MAC, IP)
  observations so excluding a gateway does not wipe the routed assets.
