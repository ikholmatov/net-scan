# Implementation plan

Each step: failing test → minimal code → green → refactor.

| # | Package | Responsibility |
|---|---|---|
| 1 | `internal/target` | Parse CIDR / ranges / IPs / hostnames / files into a deduplicated, sorted `[]netip.Addr`; size cap |
| 2 | `internal/ports` | Port-spec parsing, default list, top-N ranking, service names |
| 3 | `internal/oui` | Embedded gzipped OUI table, prefix lookup; `go generate` fetcher |
| 4 | `internal/model` | `Host`, events, `Diff` for rescan highlighting |
| 5 | `internal/engine` | Pipeline: discovery → enrichment, event stream; interfaces `Discoverer`, `Resolver`, `PortScanner` |
| 6 | `internal/portscan` | TCP connect scanner with shared semaphore (loopback integration test) |
| 7 | `internal/resolve` | Reverse DNS + unicast mDNS PTR (tested against a local UDP fake) |
| 8 | `internal/netif` | Default interface, interface listing, local-subnet checks |
| 9 | `internal/discover` | ARP sweeper over a `LinkConn` (fake in tests), raw ICMP, TCP probe, ARP cache, Windows native, capability detection, composite |
| 10 | `internal/output` | table / json / ndjson / csv writers |
| 11 | `internal/tui` | Bubble Tea model, custom table, filter/sort/diff/export/log pane; `teatest` snapshots |
| 12 | `cmd/net-scan` | Flags, wiring, signal handling, exit codes |
| 13 | release | README, `.goreleaser.yaml`, `.gitlab-ci.yml`, `.golangci.yml` |
