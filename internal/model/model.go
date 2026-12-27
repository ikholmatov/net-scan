// Package model holds the scan result types and the event stream contract
// shared by the engine, the TUI and the headless writers.
package model

import (
	"net"
	"net/netip"
	"slices"
	"time"
)

// Status of a host.
type Status uint8

const (
	Unknown Status = iota // still being probed
	Alive
	Dead
)

func (s Status) String() string {
	switch s {
	case Alive:
		return "alive"
	case Dead:
		return "dead"
	default:
		return "scanning"
	}
}

// Change marks how a host differs from the previous scan (rescan diff).
type Change uint8

const (
	None Change = iota
	New
	Gone
	PortsChanged
)

func (c Change) String() string {
	return [...]string{"", "new", "gone", "ports-changed"}[c]
}

// Host is a full snapshot of what is known about one address.
type Host struct {
	Addr     netip.Addr
	Status   Status
	RTT      time.Duration
	Method   string // how it was found: arp, icmp, tcp, native
	Hostname string
	MAC      net.HardwareAddr
	Vendor   string
	Ports    []int // open TCP ports, ascending
	Final    bool  // enrichment finished; no further updates for this scan
	Change   Change
}

// Clone deep-copies slice fields so snapshots can cross goroutines safely.
func (h Host) Clone() Host {
	h.Ports = slices.Clone(h.Ports)
	h.MAC = slices.Clone(h.MAC)
	return h
}

// Event is emitted by the engine. Concrete types: HostUpdate, Progress, Done.
type Event interface{ event() }

// HostUpdate carries the latest snapshot of a host; consumers replace by Addr.
type HostUpdate struct{ Host Host }

// Progress reports discovery progress.
type Progress struct {
	Probed int // targets whose discovery verdict is known
	Total  int
	Alive  int
}

// Done is the final event of a scan.
type Done struct {
	Elapsed time.Duration
	Err     error // non-nil if the scan was aborted by an error
}

func (HostUpdate) event() {}
func (Progress) event()   {}
func (Done) event()       {}

// Diff compares a finished scan with the previous one and returns curr with
// Change markers set. Hosts alive in prev but missing or dead in curr are
// included as Dead+Gone. A nil prev (first scan) marks nothing.
func Diff(prev, curr map[netip.Addr]Host) map[netip.Addr]Host {
	out := make(map[netip.Addr]Host, len(curr)+len(prev))
	for addr, h := range curr {
		h.Change = None
		if prev != nil {
			old, had := prev[addr]
			wasAlive := had && old.Status == Alive
			switch {
			case h.Status == Alive && !wasAlive:
				h.Change = New
			case h.Status != Alive && wasAlive:
				h.Change = Gone
			case h.Status == Alive && !slices.Equal(old.Ports, h.Ports):
				h.Change = PortsChanged
			}
		}
		out[addr] = h
	}
	for addr, old := range prev {
		if _, ok := curr[addr]; !ok && old.Status == Alive {
			old.Status = Dead
			old.Change = Gone
			out[addr] = old
		}
	}
	return out
}
