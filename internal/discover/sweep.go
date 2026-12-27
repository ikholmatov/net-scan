// Package discover implements host discovery strategies: raw ARP and ICMP
// sweeps, TCP probes, Windows native APIs, and their composition.
package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

// SweepOptions tune packet-based sweeps.
type SweepOptions struct {
	Rate     int           // packets per second; 0 = unlimited
	Retries  int           // extra rounds for targets that did not answer
	RetryGap time.Duration // pause between rounds so late replies can land
	Grace    time.Duration // wait for replies after the last packet
}

// DefaultSweep matches the spec defaults.
var DefaultSweep = SweepOptions{Rate: 5000, Retries: 2, RetryGap: 250 * time.Millisecond, Grace: time.Second}

// prober is one packet-based discovery method (ARP, ICMP, …). send is only
// called from one goroutine; recv only from another.
type prober interface {
	send(a netip.Addr) error
	// recv blocks until a frame arrives or the deadline passes. ok=false
	// means the frame was not a relevant reply.
	recv(deadline time.Time) (a netip.Addr, mac net.HardwareAddr, ok bool, err error)
	close() error
}

const recvPoll = 50 * time.Millisecond

// sweep sends one probe per target per round and reports each responder once.
func sweep(ctx context.Context, targets []netip.Addr, p prober, o SweepOptions, sink engine.Sink, method string) error {
	defer p.close()
	index := make(map[netip.Addr]int, len(targets))
	for i, a := range targets {
		index[a] = i
	}
	sentAt := make([]atomic.Int64, len(targets))
	seen := make([]atomic.Bool, len(targets))
	var remaining atomic.Int64
	remaining.Store(int64(len(targets)))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			a, mac, ok, err := p.recv(time.Now().Add(recvPoll))
			if err != nil {
				if isTimeout(err) {
					continue
				}
				return
			}
			i, want := index[a]
			if !ok || !want || seen[i].Swap(true) {
				continue
			}
			remaining.Add(-1)
			rtt := time.Duration(time.Now().UnixNano() - sentAt[i].Load())
			sink.Found(engine.Found{Addr: a, MAC: mac, RTT: rtt, Method: method})
		}
	}()

	var lim *rate.Limiter
	if o.Rate > 0 {
		lim = rate.NewLimiter(rate.Limit(o.Rate), max(1, o.Rate/200))
	}

send:
	for round := 0; round <= o.Retries; round++ {
		if round > 0 {
			if remaining.Load() == 0 || !sleepCtx(ctx, o.RetryGap) {
				break
			}
		}
		for i, a := range targets {
			if seen[i].Load() {
				continue
			}
			if lim != nil {
				if err := lim.Wait(ctx); err != nil {
					break send
				}
			} else if ctx.Err() != nil {
				break send
			}
			sentAt[i].Store(time.Now().UnixNano())
			if err := p.send(a); err != nil && isNoBuffer(err) {
				time.Sleep(time.Millisecond) // kernel queue full: back off once
				_ = p.send(a)                // a lost probe is retried next round
			}
			if round == 0 {
				sink.Probed(1)
			}
		}
	}

	grace := o.Grace
	if ctx.Err() != nil {
		grace = min(grace, 200*time.Millisecond) // drain in-flight replies only
	}
	deadline := time.Now().Add(grace)
	for remaining.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(min(10*time.Millisecond, time.Until(deadline)))
	}
	close(stop)
	wg.Wait()
	return ctx.Err()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
