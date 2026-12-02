# Implementation Plan

Each step ends with passing tests and a commit. `make test` = `go vet ./... && go test ./...`.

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
| 8 | Linux live integration in privileged container; macOS sudo smoke script | `make integration` passes in container; macOS script run by user | ◐ (Linux ☑, macOS pending user sudo run) |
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
