package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

type recordingDisc struct {
	mu   sync.Mutex
	got  []netip.Addr
	find []netip.Addr
	err  error
}

func (r *recordingDisc) Discover(_ context.Context, targets []netip.Addr, s engine.Sink) error {
	r.mu.Lock()
	r.got = append(r.got, targets...)
	r.mu.Unlock()
	for _, a := range r.find {
		s.Found(engine.Found{Addr: a})
	}
	s.Probed(len(targets))
	return r.err
}

func TestMultiRoutesTargetsAndProgress(t *testing.T) {
	local, routed := netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("8.8.8.8")
	arp := &recordingDisc{find: []netip.Addr{local}}
	icmp := &recordingDisc{}
	tcp := &recordingDisc{find: []netip.Addr{routed}}
	isLocal := lan.Contains

	m := Multi{
		{D: arp, Match: isLocal, Progress: true},
		{D: icmp, Match: func(a netip.Addr) bool { return !isLocal(a) }, Progress: true},
		{D: tcp, Match: func(a netip.Addr) bool { return !isLocal(a) }},
	}
	sink := newRecSink()
	if err := m.Discover(context.Background(), []netip.Addr{local, routed}, sink); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(arp.got, []netip.Addr{local}) || !slices.Equal(icmp.got, []netip.Addr{routed}) || !slices.Equal(tcp.got, []netip.Addr{routed}) {
		t.Fatalf("routing wrong: arp=%v icmp=%v tcp=%v", arp.got, icmp.got, tcp.got)
	}
	if sink.probed != 2 {
		t.Fatalf("probed = %d, want 2 (non-progress parts must not double count)", sink.probed)
	}
	if len(sink.found) != 2 {
		t.Fatalf("found = %v", sink.found)
	}
}

func TestMultiSkipsPartsWithNoTargets(t *testing.T) {
	arp := &recordingDisc{err: errors.New("must not be called")}
	m := Multi{{D: arp, Match: func(netip.Addr) bool { return false }}}
	if err := m.Discover(context.Background(), []netip.Addr{netip.MustParseAddr("1.1.1.1")}, newRecSink()); err != nil {
		t.Fatalf("part without targets should be skipped, got %v", err)
	}
}

func TestMultiReturnsError(t *testing.T) {
	m := Multi{{D: &recordingDisc{err: errors.New("boom")}}}
	if err := m.Discover(context.Background(), []netip.Addr{netip.MustParseAddr("1.1.1.1")}, newRecSink()); err == nil {
		t.Fatal("expected error")
	}
}

func TestTCPDiscoverLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: uses loopback sockets")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	d := &TCP{Ports: []int{port}, Timeout: func(netip.Addr) time.Duration { return 200 * time.Millisecond }, Concurrency: 16}
	sink := newRecSink()
	lo, blackhole := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")
	if err := d.Discover(context.Background(), []netip.Addr{lo, blackhole}, sink); err != nil {
		t.Fatal(err)
	}
	if f, ok := sink.found[lo]; !ok || f.Method != "tcp" {
		t.Fatalf("loopback not found: %+v", sink.found)
	}
	if _, ok := sink.found[blackhole]; ok {
		t.Fatal("TEST-NET address must not be alive")
	}
	if sink.probed != 2 {
		t.Fatalf("probed = %d", sink.probed)
	}
}
