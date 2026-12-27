package portscan

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// listen opens a TCP listener on loopback and returns its port.
func listen(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort returns a port that was free a moment ago.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

func TestScanFindsOpenPorts(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: uses loopback sockets")
	}
	open1, open2, closed := listen(t), listen(t), closedPort(t)
	s := New(8, func(netip.Addr) time.Duration { return 500 * time.Millisecond })

	got := s.Scan(context.Background(), loopback, []int{closed, open2, open1})

	want := []int{open1, open2}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("Scan = %v, want %v", got, want)
	}
}

func TestScanWithConcurrencyOne(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: uses loopback sockets")
	}
	open := listen(t)
	s := New(1, func(netip.Addr) time.Duration { return 500 * time.Millisecond })
	list := []int{open, closedPort(t), closedPort(t), closedPort(t)}
	if got := s.Scan(context.Background(), loopback, list); !slices.Equal(got, []int{open}) {
		t.Fatalf("Scan = %v", got)
	}
}

func TestScanCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(4, func(netip.Addr) time.Duration { return time.Second })
	start := time.Now()
	// 192.0.2.0/24 is TEST-NET-1: never routed, would hang until timeout.
	got := s.Scan(ctx, netip.MustParseAddr("192.0.2.1"), []int{1, 2, 3, 4, 5, 6, 7, 8})
	if len(got) != 0 || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("cancelled scan returned %v after %v", got, time.Since(start))
	}
}

func TestProbe(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: uses loopback sockets")
	}
	open, closed := listen(t), closedPort(t)

	r := Probe(context.Background(), netip.AddrPortFrom(loopback, uint16(open)), time.Second)
	if !r.Responded || !r.Open {
		t.Fatalf("open port probe = %+v", r)
	}
	r = Probe(context.Background(), netip.AddrPortFrom(loopback, uint16(closed)), time.Second)
	if !r.Responded || r.Open {
		t.Fatalf("closed port must count as a response (RST) but not open: %+v", r)
	}
}
