package discover

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
	"gitlab.com/ikholmatov/net-scan/internal/portscan"
)

// DefaultProbePorts are tried when ARP is unavailable. Both SYN-ACK and RST
// prove the host is up.
var DefaultProbePorts = []int{80, 443, 22, 445, 3389}

// TCP finds hosts by attempting TCP connections. Unprivileged and portable,
// but misses hosts that silently drop every probed port.
type TCP struct {
	Ports       []int
	Timeout     func(netip.Addr) time.Duration
	Concurrency int // simultaneous connection attempts
	Rate        int // connection attempts per second; 0 = unlimited
}

func (t *TCP) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	sem := make(chan struct{}, max(t.Concurrency, 1))
	var lim *rate.Limiter
	if t.Rate > 0 {
		lim = rate.NewLimiter(rate.Limit(t.Rate), max(1, t.Rate/200))
	}
	// Bound hosts in flight too, so a /16 doesn't park 65k goroutines on sem.
	hosts := make(chan struct{}, max(2*t.Concurrency/max(len(t.Ports), 1), 1))
	var wg sync.WaitGroup
	for _, addr := range targets {
		select {
		case hosts <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-hosts; wg.Done() }()
			defer sink.Probed(1)
			hostCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			var once sync.Once
			var pwg sync.WaitGroup
			for _, port := range t.Ports {
				if lim != nil && lim.Wait(hostCtx) != nil {
					break
				}
				select {
				case sem <- struct{}{}:
				case <-hostCtx.Done():
				}
				if hostCtx.Err() != nil {
					break
				}
				pwg.Add(1)
				go func() {
					defer func() { <-sem; pwg.Done() }()
					r := portscan.Probe(hostCtx, netip.AddrPortFrom(addr, uint16(port)), t.Timeout(addr))
					if r.Responded {
						once.Do(func() {
							sink.Found(engine.Found{Addr: addr, RTT: r.RTT, Method: "tcp"})
							cancel() // one answer is enough
						})
					}
				}()
			}
			pwg.Wait()
		}()
	}
	wg.Wait()
	return ctx.Err()
}
