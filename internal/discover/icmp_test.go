//go:build !windows

package discover

import (
	"context"
	"net/netip"
	"testing"
)

func TestICMPUnprivilegedLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: sends ICMP to loopback")
	}
	d := NewICMP(false, fastOpts())
	if err := d.Check(); err != nil {
		t.Skipf("unprivileged ICMP unavailable here: %v", err)
	}
	lo, blackhole := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")
	sink := newRecSink()
	if err := d.Discover(context.Background(), []netip.Addr{lo, blackhole}, sink); err != nil {
		t.Fatal(err)
	}
	f, ok := sink.found[lo]
	if !ok || f.Method != "icmp" || f.RTT <= 0 {
		t.Fatalf("loopback echo not seen: %+v", sink.found)
	}
	if _, ok := sink.found[blackhole]; ok {
		t.Fatal("TEST-NET address must not answer")
	}
	if sink.probed != 2 {
		t.Fatalf("probed = %d", sink.probed)
	}
}
