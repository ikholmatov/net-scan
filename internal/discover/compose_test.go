package discover

import (
	"context"
	"net/netip"
	"testing"
)

var (
	localT  = netip.MustParseAddr("192.168.1.5")
	routedT = netip.MustParseAddr("8.8.8.8")
)

// run executes the composed Multi and returns the total progress count.
func run(t *testing.T, m Multi) int {
	t.Helper()
	sink := newRecSink()
	if err := m.Discover(context.Background(), []netip.Addr{localT, routedT}, sink); err != nil {
		t.Fatal(err)
	}
	return sink.probed
}

func fakes(withARP, withICMP bool) (Methods, *recordingDisc, *recordingDisc, *recordingDisc) {
	arp, icmp, tcp := &recordingDisc{}, &recordingDisc{}, &recordingDisc{}
	m := Methods{TCP: tcp, IsLocal: lan.Contains}
	if withARP {
		m.ARP = arp
	}
	if withICMP {
		m.ICMP = icmp
	}
	return m, arp, icmp, tcp
}

func same(a []netip.Addr, b ...netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[netip.Addr]bool{}
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			return false
		}
	}
	return true
}

func TestComposeAutoPrivileged(t *testing.T) {
	m, arp, icmp, tcp := fakes(true, true)
	multi, err := m.Compose("auto")
	if err != nil {
		t.Fatal(err)
	}
	probed := run(t, multi)
	if !same(arp.got, localT) || !same(icmp.got, routedT) || !same(tcp.got, routedT) {
		t.Fatalf("arp=%v icmp=%v tcp=%v", arp.got, icmp.got, tcp.got)
	}
	if probed != 2 {
		t.Fatalf("probed = %d, want each target counted once", probed)
	}
}

func TestComposeAutoUnprivileged(t *testing.T) {
	m, _, icmp, tcp := fakes(false, true)
	multi, err := m.Compose("auto")
	if err != nil {
		t.Fatal(err)
	}
	probed := run(t, multi)
	if !same(tcp.got, localT, routedT) || !same(icmp.got, localT, routedT) || probed != 2 {
		t.Fatalf("icmp=%v tcp=%v probed=%d", icmp.got, tcp.got, probed)
	}
}

func TestComposeAutoTCPOnly(t *testing.T) {
	m, _, _, tcp := fakes(false, false)
	multi, err := m.Compose("auto")
	if err != nil {
		t.Fatal(err)
	}
	if probed := run(t, multi); !same(tcp.got, localT, routedT) || probed != 2 {
		t.Fatalf("tcp=%v probed=%d", tcp.got, probed)
	}
}

func TestComposeExplicitMethods(t *testing.T) {
	m, arp, _, _ := fakes(true, true)
	multi, _ := m.Compose("arp")
	run(t, multi)
	if !same(arp.got, localT) || len(multi) != 1 {
		t.Fatalf("arp method: parts=%d arp=%v", len(multi), arp.got)
	}

	m, _, icmp, _ := fakes(true, true)
	multi, _ = m.Compose("icmp")
	if p := run(t, multi); !same(icmp.got, localT, routedT) || len(multi) != 1 || p != 2 {
		t.Fatalf("icmp method: parts=%d icmp=%v", len(multi), icmp.got)
	}

	m, _, _, tcp := fakes(true, true)
	multi, _ = m.Compose("tcp")
	if p := run(t, multi); !same(tcp.got, localT, routedT) || len(multi) != 1 || p != 2 {
		t.Fatalf("tcp method: parts=%d tcp=%v", len(multi), tcp.got)
	}
}

func TestComposeAll(t *testing.T) {
	m, arp, icmp, tcp := fakes(true, true)
	multi, err := m.Compose("all")
	if err != nil {
		t.Fatal(err)
	}
	probed := run(t, multi)
	if !same(arp.got, localT) || !same(icmp.got, localT, routedT) || !same(tcp.got, localT, routedT) || probed != 2 {
		t.Fatalf("arp=%v icmp=%v tcp=%v probed=%d", arp.got, icmp.got, tcp.got, probed)
	}
}

func TestComposeErrors(t *testing.T) {
	m, _, _, _ := fakes(false, false)
	for _, method := range []string{"arp", "icmp", "bogus"} {
		if _, err := m.Compose(method); err == nil {
			t.Errorf("Compose(%q) without capability should fail", method)
		}
	}
}
