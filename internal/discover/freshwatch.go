package discover

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

// FreshARP wraps unprivileged discovery: our TCP/ICMP probes make the kernel
// ARP-resolve every local target, so a neighbour entry that appears (or
// changes MAC) during the scan proves the host answered ARP — even if it
// drops every probe. Entries that existed before the scan are ignored: the
// OS keeps them for minutes after a device leaves (≈20 min on macOS), so
// they would report ghosts as alive.
type FreshARP struct {
	Inner    engine.Discoverer
	Load     func() (map[netip.Addr]net.HardwareAddr, error)
	IsLocal  func(netip.Addr) bool
	Interval time.Duration // polling period while Inner runs (default 250ms)
	Settle   time.Duration // extra wait for late replies after Inner returns (default 300ms)
}

func (d *FreshARP) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	before, err := d.Load()
	if err != nil {
		return d.Inner.Discover(ctx, targets, sink) // no neighbour table here
	}
	interval, settle := d.Interval, d.Settle
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	if settle <= 0 {
		settle = 300 * time.Millisecond
	}

	want := make(map[netip.Addr]bool)
	for _, a := range targets {
		if d.IsLocal(a) {
			want[a] = true
		}
	}
	reported := make(map[netip.Addr]bool)
	poll := func() {
		now, err := d.Load()
		if err != nil {
			return
		}
		for a, mac := range now {
			if !want[a] || reported[a] {
				continue
			}
			if old, had := before[a]; had && old.String() == mac.String() {
				continue // possibly stale
			}
			reported[a] = true
			sink.Found(engine.Found{Addr: a, MAC: mac, Method: "arp-cache"})
		}
	}

	done := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		done <- d.Inner.Discover(ctx, targets, sink)
	}()

	t := time.NewTicker(interval)
	defer t.Stop()
	var innerErr error
loop:
	for {
		select {
		case <-t.C:
			poll()
		case innerErr = <-done:
			break loop
		}
	}
	wg.Wait()
	if ctx.Err() == nil {
		time.Sleep(settle)
	}
	poll()
	return innerErr
}
