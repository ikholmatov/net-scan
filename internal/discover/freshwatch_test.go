package discover

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

// fakeTable is an OS neighbour table the test mutates mid-scan.
type fakeTable struct {
	mu  sync.Mutex
	t   map[netip.Addr]net.HardwareAddr
	err error
}

func (f *fakeTable) load() (map[netip.Addr]net.HardwareAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return maps.Clone(f.t), nil
}

func (f *fakeTable) set(a netip.Addr, mac net.HardwareAddr) {
	f.mu.Lock()
	f.t[a] = mac
	f.mu.Unlock()
}

// slowInner simulates TCP probing: runs a while, mutating the table midway
// the way the kernel would when ARP replies arrive.
type slowInner struct {
	during func()
	found  []netip.Addr
}

func (s *slowInner) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	time.Sleep(30 * time.Millisecond)
	if s.during != nil {
		s.during()
	}
	for _, a := range s.found {
		sink.Found(engine.Found{Addr: a, Method: "tcp"})
	}
	time.Sleep(30 * time.Millisecond)
	sink.Probed(len(targets))
	return nil
}

var (
	macA = net.HardwareAddr{0xb8, 0x27, 0xeb, 0, 0, 1}
	macB = net.HardwareAddr{0xb8, 0x27, 0xeb, 0, 0, 2}
)

func TestFreshARPReportsOnlyEntriesLearnedDuringScan(t *testing.T) {
	stale := netip.MustParseAddr("192.168.1.10")   // cached before scan: may be long gone
	quiet := netip.MustParseAddr("192.168.1.11")   // drops TCP/ICMP but answers ARP
	moved := netip.MustParseAddr("192.168.1.12")   // IP now owned by a different device
	other := netip.MustParseAddr("192.168.1.99")   // learned, but not a target
	routed := netip.MustParseAddr("10.9.9.9")      // never local
	tcpOnly := netip.MustParseAddr("192.168.1.13") // found by the inner discoverer

	tbl := &fakeTable{t: map[netip.Addr]net.HardwareAddr{stale: macA, moved: macA}}
	inner := &slowInner{found: []netip.Addr{tcpOnly}, during: func() {
		tbl.set(quiet, macB)
		tbl.set(moved, macB)
		tbl.set(other, macB)
	}}
	d := &FreshARP{Inner: inner, Load: tbl.load, IsLocal: lan.Contains, Interval: 10 * time.Millisecond, Settle: 20 * time.Millisecond}

	sink := newRecSink()
	if err := d.Discover(context.Background(), []netip.Addr{stale, quiet, moved, routed, tcpOnly}, sink); err != nil {
		t.Fatal(err)
	}

	if _, ok := sink.found[stale]; ok {
		t.Error("pre-existing (possibly stale) entry must not count as alive")
	}
	if f, ok := sink.found[quiet]; !ok || f.Method != "arp-cache" || f.MAC.String() != macB.String() {
		t.Errorf("quiet host learned during scan = %+v, %v", f, ok)
	}
	if f, ok := sink.found[moved]; !ok || f.MAC.String() != macB.String() {
		t.Errorf("entry whose MAC changed during scan = %+v, %v", f, ok)
	}
	if _, ok := sink.found[other]; ok {
		t.Error("non-target entry reported")
	}
	if _, ok := sink.found[tcpOnly]; !ok {
		t.Error("inner discoverer results must pass through")
	}
	if sink.probed != 5 {
		t.Errorf("probed = %d, want inner's progress passed through", sink.probed)
	}
}

func TestFreshARPEntryAddedAfterInnerFinishesIsCaughtBySettle(t *testing.T) {
	late := netip.MustParseAddr("192.168.1.20")
	tbl := &fakeTable{t: map[netip.Addr]net.HardwareAddr{}}
	inner := &slowInner{}
	d := &FreshARP{Inner: inner, Load: tbl.load, IsLocal: lan.Contains, Interval: time.Hour, Settle: 50 * time.Millisecond}
	go func() {
		time.Sleep(75 * time.Millisecond) // inner done at ~60ms; settle window open until ~110ms
		tbl.set(late, macA)
	}()
	sink := newRecSink()
	if err := d.Discover(context.Background(), []netip.Addr{late}, sink); err != nil {
		t.Fatal(err)
	}
	if _, ok := sink.found[late]; !ok {
		t.Fatal("reply landing during the settle window was missed")
	}
}

func TestFreshARPWithoutTableFallsBackToInner(t *testing.T) {
	tcpOnly := netip.MustParseAddr("192.168.1.13")
	tbl := &fakeTable{t: map[netip.Addr]net.HardwareAddr{}, err: errors.New("no ARP table")}
	d := &FreshARP{Inner: &slowInner{found: []netip.Addr{tcpOnly}}, Load: tbl.load, IsLocal: lan.Contains}
	sink := newRecSink()
	if err := d.Discover(context.Background(), []netip.Addr{tcpOnly}, sink); err != nil {
		t.Fatal(err)
	}
	if len(sink.found) != 1 {
		t.Fatalf("found = %v", sink.found)
	}
}
