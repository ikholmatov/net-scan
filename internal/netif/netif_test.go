package netif

import (
	"net/netip"
	"testing"
)

func iface(name, prefix string) Iface {
	p := netip.MustParsePrefix(prefix)
	return Iface{Name: name, Addr: p.Addr(), Prefix: p.Masked(), Up: true}
}

func TestPickByLocalAddr(t *testing.T) {
	list := []Iface{iface("utun3", "10.8.0.2/32"), iface("en0", "192.168.1.34/24"), iface("bridge0", "192.168.64.1/24")}
	got, err := pick(list, netip.MustParseAddr("192.168.1.34"))
	if err != nil || got.Name != "en0" {
		t.Fatalf("pick = %+v, %v", got, err)
	}
}

func TestPickFallsBackToFirstUsable(t *testing.T) {
	lo := iface("lo0", "127.0.0.1/8")
	lo.Loopback = true
	down := iface("en5", "10.1.1.1/24")
	down.Up = false
	list := []Iface{lo, down, iface("en1", "172.16.5.9/16")}
	got, err := pick(list, netip.Addr{})
	if err != nil || got.Name != "en1" {
		t.Fatalf("pick = %+v, %v", got, err)
	}
}

func TestPickNoInterfaces(t *testing.T) {
	if _, err := pick(nil, netip.Addr{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestContains(t *testing.T) {
	i := iface("en0", "192.168.1.34/24")
	if !i.Contains(netip.MustParseAddr("192.168.1.200")) || i.Contains(netip.MustParseAddr("192.168.2.1")) {
		t.Fatal("Contains wrong")
	}
}

func TestScanPrefixClampsHugeSubnets(t *testing.T) {
	if got := iface("en0", "192.168.1.34/24").ScanPrefix(); got.String() != "192.168.1.0/24" {
		t.Fatalf("ScanPrefix = %s", got)
	}
	if got := iface("en0", "10.50.7.3/8").ScanPrefix(); got.String() != "10.50.0.0/16" {
		t.Fatalf("ScanPrefix(/8) = %s, want clamp to /16 around own address", got)
	}
}
