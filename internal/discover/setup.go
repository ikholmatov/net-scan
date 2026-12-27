package discover

import (
	"net"
	"net/netip"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
	"gitlab.com/ikholmatov/net-scan/internal/netif"
)

// Mode describes the privilege level discovery runs at.
type Mode string

const (
	ModeRaw          Mode = "raw"          // raw ARP + ICMP sockets
	ModeUnprivileged Mode = "unprivileged" // TCP probes, datagram ICMP, OS ARP cache
	ModeNative       Mode = "native"       // Windows iphlpapi
)

// Options configure Build.
type Options struct {
	Iface       netif.Iface
	Method      string
	Sweep       SweepOptions
	TCPTimeout  func(netip.Addr) time.Duration
	ProbePorts  []int
	Concurrency int // simultaneous TCP connects / native workers
}

// Setup is a ready-to-use discovery configuration.
type Setup struct {
	Discoverer engine.Discoverer
	Mode       Mode
	Hint       string // user-facing note, e.g. how to unlock raw mode
	MACLookup  func(netip.Addr) net.HardwareAddr
	closers    []func() error
}

// Close releases sockets held across scans.
func (s *Setup) Close() {
	for _, c := range s.closers {
		_ = c() // best effort on shutdown
	}
}

// Build detects capabilities (by trying to open the sockets, not by checking
// uid) and composes the discovery plan for o.Method.
func Build(o Options) (*Setup, error) {
	if len(o.ProbePorts) == 0 {
		o.ProbePorts = DefaultProbePorts
	}
	m := Methods{
		TCP:     &TCP{Ports: o.ProbePorts, Timeout: o.TCPTimeout, Concurrency: o.Concurrency, Rate: o.Sweep.Rate},
		IsLocal: o.Iface.Contains,
	}
	s := &Setup{}
	platformMethods(o, &m, s)

	multi, err := m.Compose(o.Method)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.Discoverer = multi
	if s.Mode == ModeUnprivileged && (o.Method == "auto" || o.Method == "all" || o.Method == "") {
		// Catch hosts that ignore every probe but still answer the kernel's ARP.
		s.Discoverer = &FreshARP{Inner: multi, Load: loadSystemARP, IsLocal: o.Iface.Contains}
	}

	cache := NewARPCache()
	s.MACLookup = func(a netip.Addr) net.HardwareAddr {
		if !o.Iface.Contains(a) {
			return nil // beyond the router we'd only learn the gateway's MAC
		}
		return cache.Lookup(a)
	}
	return s, nil
}
