package discover

import (
	"context"
	"net/netip"
	"sync"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

// Part is one discoverer within a Multi.
type Part struct {
	D        engine.Discoverer
	Match    func(netip.Addr) bool // targets this part handles; nil = all
	Progress bool                  // whether its Probed counts drive the progress bar
}

// Multi runs several discoverers concurrently: a host is alive if any of
// them finds it. Exactly one progress-reporting part should cover each target.
type Multi []Part

func (m Multi) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for _, part := range m {
		sub := targets
		if part.Match != nil {
			sub = nil
			for _, a := range targets {
				if part.Match(a) {
					sub = append(sub, a)
				}
			}
		}
		if len(sub) == 0 {
			continue
		}
		s := sink
		if !part.Progress {
			s = quietSink{sink}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := part.D.Discover(ctx, sub, s); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return firstErr
}

type quietSink struct{ engine.Sink }

func (quietSink) Probed(int) {}
