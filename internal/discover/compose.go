package discover

import (
	"fmt"
	"net/netip"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

// Methods holds the discoverers available on this machine. ARP and ICMP are
// nil when the capability is missing.
type Methods struct {
	ARP     engine.Discoverer // local subnet only
	ICMP    engine.Discoverer
	TCP     engine.Discoverer // always available
	IsLocal func(netip.Addr) bool
}

// MethodNames are accepted by Compose.
var MethodNames = []string{"auto", "arp", "icmp", "tcp", "all"}

// Compose builds the discovery plan for a --method value. Every target is
// covered by exactly one progress-reporting part.
func (m Methods) Compose(method string) (Multi, error) {
	local := m.IsLocal
	routed := func(a netip.Addr) bool { return !local(a) }

	switch method {
	case "auto", "":
		if m.ARP != nil { // ARP is decisive on the LAN; beyond the router use ICMP + TCP
			return append(Multi{{D: m.ARP, Match: local, Progress: true}}, m.icmpAndTCP(routed)...), nil
		}
		return m.icmpAndTCP(nil), nil
	case "arp":
		if m.ARP == nil {
			return nil, fmt.Errorf("--method arp needs raw socket access (run with sudo)")
		}
		return Multi{{D: m.ARP, Match: local, Progress: true}}, nil
	case "icmp":
		if m.ICMP == nil {
			return nil, fmt.Errorf("--method icmp is unavailable: ICMP sockets cannot be opened")
		}
		return Multi{{D: m.ICMP, Progress: true}}, nil
	case "tcp":
		return Multi{{D: m.TCP, Progress: true}}, nil
	case "all":
		if m.ARP == nil {
			return m.icmpAndTCP(nil), nil
		}
		out := Multi{{D: m.ARP, Match: local, Progress: true}, {D: m.TCP, Match: local}}
		if m.ICMP != nil {
			out = append(out, Part{D: m.ICMP, Match: local})
		}
		return append(out, m.icmpAndTCP(routed)...), nil
	}
	return nil, fmt.Errorf("unknown --method %q (want one of %v)", method, MethodNames)
}

// icmpAndTCP covers match (nil = all) with TCP plus ICMP when available.
// TCP reports progress: it is the slowest, so the bar stays honest.
func (m Methods) icmpAndTCP(match func(netip.Addr) bool) Multi {
	out := Multi{{D: m.TCP, Match: match, Progress: true}}
	if m.ICMP != nil {
		out = append(out, Part{D: m.ICMP, Match: match})
	}
	return out
}
