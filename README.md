# net-scan

Fast network scanner for the terminal, in the spirit of Angry IP Scanner:
live TUI, scriptable output, one static binary for macOS, Linux and Windows.

```
net-scan · 192.168.1.0/24 · en0 · raw                              12 alive / 254 · 1.42s
██████████████████████████████ 254/254 done
   IP              STATUS   LATENCY HOSTNAME          MAC               VENDOR          PORTS
>  192.168.1.1     alive    1.8ms   router.lan        b8:27:eb:00:00:01 TP-LINK…        53/dns,80/http,443/https
 + 192.168.1.20    alive    4.2ms   pi.lan            b8:27:eb:00:00:03 Raspberry Pi…   22/ssh
 - 192.168.1.33    gone             iphone.local      a6:11:22:33:44:55 (randomized…
```

## Install

```sh
go install gitlab.com/ikholmatov/net-scan/cmd/net-scan@latest
```

or grab a binary from the [GitLab](https://gitlab.com/ikholmatov/net-scan/-/releases) or [GitHub](https://github.com/ikholmatov/net-scan/releases) releases page (built with GoReleaser, `CGO_ENABLED=0`). GitHub is a mirror; the module path stays `gitlab.com/ikholmatov/net-scan`.

## Usage

```sh
net-scan                          # TUI, scans the default interface's subnet
net-scan 10.0.0.0/24              # CIDR
net-scan 192.168.1.10-200         # last-octet range
net-scan 10.0.0.250-10.0.1.5      # full range
net-scan printer.lan,10.0.0.1     # hostnames and lists
net-scan -f targets.txt           # one spec per line, # comments
net-scan -I en1                   # scan from a specific interface
net-scan --list-ifaces
```

Headless output (default `table` when stdout is not a terminal):

```sh
net-scan -o json   > hosts.json   # array, written at the end
net-scan -o ndjson | jq .ip       # streamed, one host per line
net-scan -o csv --all             # include dead hosts
```

Ports: `-p 22,80,8000-8100`, `--top-ports 50`, `--no-ports`. Discovery:
`--method auto|arp|icmp|tcp|all`. Tuning: `--rate`, `--retries`,
`--timeout`, `--dns-timeout`, `-c/--concurrency`. Logs: `-v`, `-vv`,
`--debug-file`.

### TUI keys

| Key | Action |
|---|---|
| `↑↓` / `jk`, `PgUp/PgDn`, `g/G` | move |
| `enter` | host details |
| `/` | filter (IP, hostname, MAC, vendor, ports) |
| `s` | cycle sort column |
| `a` | toggle alive-only / all |
| `r` | rescan, highlighting changes (`+` new, `-` gone, `*` ports changed) |
| `e` then `j`/`c` | export visible rows as JSON / CSV |
| `c` | copy selected IP |
| `l` | log pane |
| `esc` | cancel scan / close details / clear filter |
| `q`, `Ctrl+C` | quit |

Headless `Ctrl+C`: first press stops probing and prints partial results
(exit 130); second press exits immediately.

## Privileges and modes

The header shows which mode is active. Mode is chosen by **trying** to open
the sockets, not by checking for root.

| Mode | When | How hosts are found |
|---|---|---|
| `raw` | Linux with `CAP_NET_RAW` (root or `sudo setcap cap_net_raw+ep $(which net-scan)`), macOS with access to `/dev/bpf*` (root or Wireshark's ChmodBPF) | broadcast ARP on the local subnet (finds firewalled hosts, reliable MACs); ICMP + TCP beyond the router |
| `unprivileged` | everything else on Linux/macOS | TCP probes to 80/443/22/445/3389 (SYN-ACK **or** RST ⇒ alive), datagram ICMP where allowed, MACs from the OS ARP cache; a local host whose ARP entry appears (or changes MAC) during the scan counts as alive (`arp-cache`), so devices that drop every probe are still found — entries that predate the scan are ignored because the OS keeps them for minutes after a device leaves |
| `native` | Windows | `SendARP` + `IcmpSendEcho` from iphlpapi; no admin rights, no Npcap |

## Speed

Packets go out through a rate limiter (5000 pps by default) from one
sender, and one receiver matches the replies. Live hosts go straight into
an enrichment pool (reverse DNS, unicast mDNS and port scan run at the same
time) while discovery is still running.

Measured on an M1 Pro with no privileges, scanning a /24 with the default
ports: about 1.7s end to end.

## Development

```sh
go test ./...            # unit + loopback integration tests
go test -short ./...     # unit tests only
sudo NETSCAN_RAW_TEST=1 go test -run RawARP -v ./internal/discover/  # raw ARP on your LAN
go test ./internal/tui -run Golden -update      # refresh TUI snapshot
go generate ./internal/oui                       # refresh IEEE vendor table
```

Layout: `internal/target` (target parsing), `ports`, `oui`, `model` (types
and rescan diff), `engine` (the pipeline), `discover` (ARP/ICMP/TCP/native
and capability detection), `portscan`, `resolve` (DNS + mDNS), `netif`,
`output`, `tui`; `cmd/net-scan` connects them. See `docs/SPEC.md`.

Vendor data: IEEE MA-L registry. License: MIT.
