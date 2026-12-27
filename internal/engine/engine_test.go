package engine

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/model"
)

var (
	a1 = netip.MustParseAddr("10.0.0.1")
	a2 = netip.MustParseAddr("10.0.0.2")
	a3 = netip.MustParseAddr("10.0.0.3")
	a4 = netip.MustParseAddr("10.0.0.4")

	mac1 = net.HardwareAddr{0xb8, 0x27, 0xeb, 1, 2, 3}
	mac3 = net.HardwareAddr{0x00, 0x03, 0x93, 4, 5, 6}
)

// fakeDiscoverer reports the configured hosts, optionally running hook between them.
type fakeDiscoverer struct {
	found []Found
	hook  func(i int) // called after found[i] was reported
}

func (f *fakeDiscoverer) Discover(ctx context.Context, targets []netip.Addr, s Sink) error {
	for i, fd := range f.found {
		s.Found(fd)
		if f.hook != nil {
			f.hook(i)
		}
	}
	s.Probed(len(targets))
	return ctx.Err()
}

type fakeResolver map[netip.Addr]string

func (r fakeResolver) Resolve(_ context.Context, a netip.Addr) string { return r[a] }

type fakePorts struct {
	mu      sync.Mutex
	open    map[netip.Addr][]int
	called  chan netip.Addr
	gotList []int
}

func (p *fakePorts) Scan(_ context.Context, a netip.Addr, list []int) []int {
	p.mu.Lock()
	p.gotList = list
	p.mu.Unlock()
	if p.called != nil {
		p.called <- a
	}
	return p.open[a]
}

func vendorOf(m net.HardwareAddr) string {
	if m[0] == 0xb8 {
		return "Raspberry Pi Foundation"
	}
	return "Apple, Inc."
}

// collect drains events, returning final host state, all events and the Done event.
func collect(t *testing.T, ch <-chan model.Event) (map[netip.Addr]model.Host, []model.Event, model.Done) {
	t.Helper()
	hosts := map[netip.Addr]model.Host{}
	var evs []model.Event
	var done model.Done
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return hosts, evs, done
			}
			evs = append(evs, ev)
			switch e := ev.(type) {
			case model.HostUpdate:
				hosts[e.Host.Addr] = e.Host
			case model.Done:
				done = e
			}
		case <-timeout:
			t.Fatal("engine did not close event channel")
		}
	}
}

func TestRunMergesDiscoveryAndEnrichment(t *testing.T) {
	ports := &fakePorts{open: map[netip.Addr][]int{a1: {22, 80}}}
	e := New(Config{
		Discoverer: &fakeDiscoverer{found: []Found{
			{Addr: a1, MAC: mac1, RTT: 3 * time.Millisecond, Method: "arp"},
			{Addr: a3, MAC: mac3, Method: "arp"},
		}},
		Resolvers: []Resolver{fakeResolver{a1: "pi.lan"}},
		Ports:     ports,
		PortList:  []int{22, 80, 443},
		Vendor:    vendorOf,
	})

	hosts, evs, done := collect(t, e.Run(context.Background(), []netip.Addr{a1, a2, a3, a4}))

	if done.Err != nil {
		t.Fatalf("Done.Err = %v", done.Err)
	}
	if _, last := evs[len(evs)-1].(model.Done); !last {
		t.Fatalf("last event must be Done, got %T", evs[len(evs)-1])
	}

	h1 := hosts[a1]
	if h1.Status != model.Alive || h1.Hostname != "pi.lan" || !slices.Equal(h1.Ports, []int{22, 80}) ||
		h1.Vendor != "Raspberry Pi Foundation" || h1.RTT != 3*time.Millisecond || !h1.Final || h1.Method != "arp" {
		t.Fatalf("a1 = %+v", h1)
	}
	if h3 := hosts[a3]; h3.Status != model.Alive || h3.Vendor != "Apple, Inc." || !h3.Final {
		t.Fatalf("a3 = %+v", h3)
	}
	for _, a := range []netip.Addr{a2, a4} {
		if hosts[a].Status != model.Dead || !hosts[a].Final {
			t.Fatalf("%s = %+v, want dead+final", a, hosts[a])
		}
	}
	if !slices.Equal(ports.gotList, []int{22, 80, 443}) {
		t.Fatalf("port scanner got list %v", ports.gotList)
	}

	var last model.Progress
	for _, ev := range evs {
		if p, ok := ev.(model.Progress); ok {
			last = p
		}
	}
	if last.Total != 4 || last.Probed != 4 || last.Alive != 2 {
		t.Fatalf("final progress = %+v", last)
	}
}

func TestEnrichmentStartsBeforeDiscoveryEnds(t *testing.T) {
	ports := &fakePorts{called: make(chan netip.Addr, 2)} // room for a2's signal; the hook consumes a1's
	disc := &fakeDiscoverer{
		found: []Found{{Addr: a1}, {Addr: a2}},
		hook: func(i int) {
			if i != 0 {
				return
			}
			select {
			case <-ports.called: // a1 is being port-scanned while discovery is still running
			case <-time.After(2 * time.Second):
				t.Error("enrichment did not start while discovery was in progress")
			}
		},
	}
	e := New(Config{Discoverer: disc, Ports: ports, PortList: []int{22}})
	collect(t, e.Run(context.Background(), []netip.Addr{a1, a2}))
}

func TestResolverPriority(t *testing.T) {
	e := New(Config{
		Discoverer: &fakeDiscoverer{found: []Found{{Addr: a1}, {Addr: a2}}},
		Resolvers: []Resolver{
			fakeResolver{a1: "dns-name.lan"},                      // DNS (preferred)
			fakeResolver{a1: "mdns-name.local", a2: "only.local"}, // mDNS fallback
		},
	})
	hosts, _, _ := collect(t, e.Run(context.Background(), []netip.Addr{a1, a2}))
	if hosts[a1].Hostname != "dns-name.lan" || hosts[a2].Hostname != "only.local" {
		t.Fatalf("hostnames = %q, %q", hosts[a1].Hostname, hosts[a2].Hostname)
	}
}

func TestMACLookupFillsMissingMAC(t *testing.T) {
	e := New(Config{
		Discoverer: &fakeDiscoverer{found: []Found{{Addr: a1, Method: "tcp"}}},
		MACLookup: func(a netip.Addr) net.HardwareAddr {
			if a == a1 {
				return mac1
			}
			return nil
		},
		Vendor: vendorOf,
	})
	hosts, _, _ := collect(t, e.Run(context.Background(), []netip.Addr{a1}))
	if hosts[a1].MAC.String() != mac1.String() || hosts[a1].Vendor != "Raspberry Pi Foundation" {
		t.Fatalf("a1 = %+v", hosts[a1])
	}
}

func TestDuplicateFoundAddsMissingMAC(t *testing.T) {
	e := New(Config{
		Discoverer: &fakeDiscoverer{found: []Found{
			{Addr: a1, Method: "icmp", RTT: time.Millisecond},
			{Addr: a1, Method: "arp", MAC: mac1},
		}},
		Vendor: vendorOf,
	})
	hosts, _, done := collect(t, e.Run(context.Background(), []netip.Addr{a1}))
	h := hosts[a1]
	if h.MAC.String() != mac1.String() || h.Method != "icmp" || h.RTT != time.Millisecond {
		t.Fatalf("a1 = %+v (first method/RTT kept, MAC merged)", h)
	}
	if done.Err != nil {
		t.Fatal(done.Err)
	}
}

func TestCancelStopsWithoutMarkingDead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	disc := &fakeDiscoverer{found: []Found{{Addr: a1}}, hook: func(int) { cancel() }}
	e := New(Config{Discoverer: disc})
	hosts, _, done := collect(t, e.Run(ctx, []netip.Addr{a1, a2}))
	if done.Err == nil {
		t.Fatal("expected Done.Err after cancel")
	}
	if _, ok := hosts[a2]; ok {
		t.Fatalf("unprobed host must not be reported after cancel: %+v", hosts[a2])
	}
	if hosts[a1].Status != model.Alive {
		t.Fatalf("partial results must be kept: %+v", hosts[a1])
	}
}
