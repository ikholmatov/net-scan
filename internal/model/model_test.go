package model

import (
	"net/netip"
	"testing"
)

var (
	a1 = netip.MustParseAddr("10.0.0.1")
	a2 = netip.MustParseAddr("10.0.0.2")
	a3 = netip.MustParseAddr("10.0.0.3")
	a4 = netip.MustParseAddr("10.0.0.4")
)

func alive(a netip.Addr, ports ...int) Host {
	return Host{Addr: a, Status: Alive, Ports: ports}
}

func TestDiff(t *testing.T) {
	prev := map[netip.Addr]Host{
		a1: alive(a1, 22),
		a2: alive(a2, 80),
		a3: alive(a3),
		a4: {Addr: a4, Status: Dead},
	}
	curr := map[netip.Addr]Host{
		a1: alive(a1, 22),      // unchanged
		a2: alive(a2, 80, 443), // ports changed
		// a3 disappeared entirely (not even reported dead)
		a4: alive(a4), // was dead, now alive => new
	}

	got := Diff(prev, curr)

	want := map[netip.Addr]Change{a1: None, a2: PortsChanged, a3: Gone, a4: New}
	if len(got) != len(want) {
		t.Fatalf("Diff returned %d hosts, want %d: %v", len(got), len(want), got)
	}
	for addr, c := range want {
		if got[addr].Change != c {
			t.Errorf("%s change = %v, want %v", addr, got[addr].Change, c)
		}
	}
	if got[a3].Status != Dead {
		t.Errorf("gone host should be marked dead, got %v", got[a3].Status)
	}
}

func TestDiffFirstScanMarksNothing(t *testing.T) {
	got := Diff(nil, map[netip.Addr]Host{a1: alive(a1)})
	if got[a1].Change != None {
		t.Fatalf("first scan should not mark hosts as new, got %v", got[a1].Change)
	}
}

func TestDiffAliveToDeadIsGone(t *testing.T) {
	prev := map[netip.Addr]Host{a1: alive(a1)}
	curr := map[netip.Addr]Host{a1: {Addr: a1, Status: Dead}}
	if got := Diff(prev, curr); got[a1].Change != Gone {
		t.Fatalf("change = %v, want Gone", got[a1].Change)
	}
}

func TestStatusString(t *testing.T) {
	if Alive.String() != "alive" || Dead.String() != "dead" || Unknown.String() != "scanning" {
		t.Fatal("unexpected status strings")
	}
}

func TestHostClone(t *testing.T) {
	h := Host{Addr: a1, Ports: []int{22}, MAC: []byte{1, 2, 3, 4, 5, 6}}
	c := h.Clone()
	c.Ports[0] = 80
	c.MAC[0] = 9
	if h.Ports[0] != 22 || h.MAC[0] != 1 {
		t.Fatal("Clone must deep-copy slices")
	}
}
