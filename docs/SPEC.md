# net-scan v1 — Specification

Fast LAN/IP scanner in Go, in the spirit of Angry IP Scanner. One static binary
per OS/arch (no cgo, no libpcap, no Npcap), with an interactive TUI and a
headless/scriptable mode that share a single engine.

## Project

- Module `gitlab.com/ikholmatov/net-scan`, binary `net-scan` (`cmd/net-scan`), engine in `internal/`.
- `go 1.23`, flags via `spf13/pflag`, no config file.
- MIT license. GoReleaser: darwin/linux/windows × amd64/arm64. GitLab CI: vet, golangci-lint, tests.

## Platforms and modes

| OS | Discovery | Privilege |
|---|---|---|
| Linux | raw ARP via `AF_PACKET` (`mdlayher/packet`), raw ICMP | `AF_PACKET` opens (root or `setcap cap_net_raw+ep`) |
| macOS | raw ARP via `/dev/bpf` (`gopacket/bsdbpf`), raw ICMP | `/dev/bpf*` opens (root or ChmodBPF) |
| Windows | native `SendARP` + `IcmpSendEcho` via `x/sys/windows` | always "native", no admin needed |
| Fallback | TCP connect probes + unprivileged UDP-ICMP + OS ARP cache (entries learned during the scan ⇒ alive, method `arp-cache`) | unprivileged; header shows hint |

Mode is detected by capability (does the socket/device open?), not by uid.

## Targets

CIDR, ranges (`192.168.1.10-200`, `192.168.1.1-192.168.2.255`), single IPs or
hostnames, comma lists, `-f file`. No argument → subnet of the default-route
interface. `-I iface` overrides the interface, `--list-ifaces` lists them. IPv4 only.

## Alive detection

Alive if **any** method answers. Local subnet: ARP is decisive. Routed targets:
ICMP + TCP probes to `80,443,22,445,3389` (SYN-ACK **or** RST ⇒ alive).
`--method arp|icmp|tcp|all` overrides.

## Data per host

Status, latency, reverse DNS + mDNS hostname, MAC, vendor (embedded gzipped
IEEE OUI, refreshed via `go generate`), open ports with service names (`22/ssh`).

## Ports

TCP connect scan. Default curated list of ~20 LAN ports. `-p 22,80,1000-2000`,
`--top-ports N`, `--no-ports`. Interface left open for a v2 SYN scanner.

## Engine

Discovery: one rate-limited sender + one receiver. Each alive host flows
straight into an enrichment pool (DNS ∥ mDNS ∥ ports) while discovery is still
running. Engine emits `HostUpdate` (full snapshot, merged by IP; `Final` when
enrichment finished), `Progress`, `Done`.

## Defaults

Retries 2, 1s grace after last packet, TCP timeout 300ms local / 1s routed,
DNS/mDNS 500ms, 5000 pps, 1024 in-flight enrichment ops. Flags: `--timeout`,
`--retries`, `--rate`, `--concurrency`.

## Performance targets

- Privileged /24 (discovery + MAC + DNS) ≤ 2s; /16 discovery ≤ 60s.
- Default ports on live hosts of a /24 ≤ 5s. Windows /24 ≈ 2–3s.

## TUI (Bubble Tea / Lip Gloss; default when stdout is a TTY)

- Header: target, interface, mode, progress, alive/total, elapsed.
- Table: IP · Status · Latency · Hostname · MAC · Vendor · Ports — live, alive-only by default.
- Keys: `↑↓/jk` move · `enter` details · `/` filter · `s` sort · `a` all/alive ·
  `r` rescan · `e` export · `c` copy IP · `l` log pane · `esc` cancel scan · `q`/Ctrl+C quit.
- Rescan diff: new hosts green, gone hosts red/dim, changed ports marked.

## Headless (`-o`)

`table` (default when not a TTY), `json` (array at end), `ndjson` (streamed),
`csv`. Progress on stderr only when stderr is a TTY. Ctrl+C once: drain, print
partial, exit 130; twice: hard exit. `--all` includes dead hosts.

## Logging

`slog`. `-v`/`-vv` to stderr in headless; TUI log pane (`l`); `--debug-file`.

## Testing

TDD. Unit tests for target/port/OUI parsing and result merging; engine tested
with fake `Discoverer`/`Resolver`/`PortScanner` (no root); loopback port-scan
integration test (skipped with `-short`); benchmarks; `teatest` TUI snapshots.

## Implementation notes (deviations from the original plan)

- macOS raw ARP uses a small in-house `/dev/bpf` wrapper on `x/sys/unix`
  (with an in-kernel ARP-only BPF filter) instead of `gopacket/bsdbpf`,
  which can only read packets, not send them. gopacket is only used in tests,
  to check our hand-encoded ARP frames independently.
- `--top-ports` uses a hand-curated ranking of ~110 ports (not derived from
  nmap-services, to avoid NPSL licensing questions); `--top-ports N` caps there.
- Default targets: the interface subnet, clamped to a /16 around our address.
  Single scans are capped at 2^20 targets.
- Locally administered MACs show vendor "(randomized MAC)".
- Bubble Tea v1.3.6 is pinned, because v2 needs a newer Go than 1.23. Its init
  queries the terminal's background colour; a terminal that never answers OSC 11
  delays startup input by up to 5s (upstream behaviour, removed in v2).

## Deferred to v2

`--watch`, SYN scan, IPv6, NetBIOS, HTTP titles/banners, config file, Windows Npcap.
