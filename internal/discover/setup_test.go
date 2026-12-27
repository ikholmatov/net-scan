//go:build linux || darwin

package discover

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/netif"
)

func defaultOpts(t *testing.T) Options {
	t.Helper()
	ifc, err := netif.Default()
	if err != nil {
		t.Skipf("no default interface: %v", err)
	}
	return Options{
		Iface: ifc, Method: "auto", Sweep: fastOpts(), Concurrency: 64,
		TCPTimeout: func(netip.Addr) time.Duration { return 300 * time.Millisecond },
	}
}

func TestBuildDetectsMode(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: opens sockets")
	}
	s, err := Build(defaultOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Discoverer == nil || s.MACLookup == nil {
		t.Fatal("incomplete setup")
	}
	if s.Mode != ModeRaw && s.Mode != ModeUnprivileged {
		t.Fatalf("mode = %q", s.Mode)
	}
	if s.Mode == ModeUnprivileged && s.Hint == "" {
		t.Fatal("unprivileged mode must explain how to get raw mode")
	}
	t.Logf("mode=%s hint=%q", s.Mode, s.Hint)
}

func TestBuildUnprivilegedUsesFreshARP(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: opens sockets")
	}
	for method, wantWrapped := range map[string]bool{"auto": true, "all": true, "tcp": false, "icmp": false} {
		o := defaultOpts(t)
		o.Method = method
		s, err := Build(o)
		if err != nil {
			if method == "icmp" {
				continue // datagram ICMP may be unavailable (Linux ping_group_range)
			}
			t.Fatal(err)
		}
		s.Close()
		if s.Mode != ModeUnprivileged {
			t.Skip("running with raw privileges; FreshARP is only for unprivileged mode")
		}
		if _, wrapped := s.Discoverer.(*FreshARP); wrapped != wantWrapped {
			t.Errorf("method %s: FreshARP wrapped = %v, want %v", method, wrapped, wantWrapped)
		}
	}
}

func TestBuildRejectsUnknownMethod(t *testing.T) {
	o := defaultOpts(t)
	o.Method = "carrier-pigeon"
	if _, err := Build(o); err == nil {
		t.Fatal("expected error")
	}
}

// TestRawARPFindsGateway needs root and a real LAN, so it is opt-in:
//
//	sudo NETSCAN_RAW_TEST=1 go test -run RawARP -v ./internal/discover/
func TestRawARPFindsGateway(t *testing.T) {
	if os.Getenv("NETSCAN_RAW_TEST") == "" {
		t.Skip("set NETSCAN_RAW_TEST=1 (as root) to sweep the local subnet")
	}
	o := defaultOpts(t)
	link, err := OpenLink(o.Iface)
	if err != nil {
		t.Skipf("raw link unavailable (needs root): %v", err)
	}
	defer link.Close()
	// Sweep the whole local subnet (clamped); on any real LAN at least the
	// gateway answers.
	p := o.Iface.ScanPrefix()
	var targets []netip.Addr
	for a := p.Addr().Next(); p.Contains(a) && len(targets) < 1024; a = a.Next() {
		if a != o.Iface.Addr {
			targets = append(targets, a)
		}
	}
	sink := newRecSink()
	if err := NewARP(link, o.Iface, DefaultSweep).Discover(context.Background(), targets, sink); err != nil {
		t.Fatal(err)
	}
	if len(sink.found) == 0 {
		t.Fatalf("no ARP replies on %s", p)
	}
	for a, f := range sink.found {
		t.Logf("%s %s %v", a, f.MAC, f.RTT)
	}
}
