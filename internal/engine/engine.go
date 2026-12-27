// Package engine runs a scan: discovery feeds alive hosts straight into a
// bounded enrichment pool (hostname resolution and port scanning) and every
// state change is published on an event stream.
package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/model"
)

// Found is a discovery verdict for one live address.
type Found struct {
	Addr   netip.Addr
	MAC    net.HardwareAddr
	RTT    time.Duration
	Method string
}

// Sink receives discovery results. Implementations must be safe for
// concurrent use.
type Sink interface {
	Found(Found)
	// Probed reports that n more targets have had their last probe sent.
	Probed(n int)
}

// Discoverer finds live hosts among targets. It returns once every target was
// probed and the reply grace period elapsed, or soon after ctx is cancelled.
// It may report the same address more than once.
type Discoverer interface {
	Discover(ctx context.Context, targets []netip.Addr, sink Sink) error
}

// Resolver returns a hostname for addr, or "" if none was found.
type Resolver interface {
	Resolve(ctx context.Context, addr netip.Addr) string
}

// PortScanner returns the open ports among list, ascending.
type PortScanner interface {
	Scan(ctx context.Context, addr netip.Addr, list []int) []int
}

// Config wires the engine. Only Discoverer is required.
type Config struct {
	Discoverer Discoverer
	Resolvers  []Resolver // run concurrently; earlier entries win
	Ports      PortScanner
	PortList   []int
	MACLookup  func(netip.Addr) net.HardwareAddr // e.g. OS ARP cache, for hosts found without a MAC
	Vendor     func(net.HardwareAddr) string
	Workers    int           // hosts enriched concurrently (default 256)
	Tick       time.Duration // progress interval (default 100ms)
}

// Engine executes scans. A single Engine may run scans sequentially.
type Engine struct{ cfg Config }

func New(cfg Config) *Engine {
	if cfg.Workers <= 0 {
		cfg.Workers = 256
	}
	if cfg.Tick <= 0 {
		cfg.Tick = 100 * time.Millisecond
	}
	return &Engine{cfg: cfg}
}

// Run starts a scan. The returned channel is closed after the Done event;
// callers must drain it until closed, even after cancelling ctx.
func (e *Engine) Run(ctx context.Context, targets []netip.Addr) <-chan model.Event {
	out := make(chan model.Event, 4096)
	s := &scan{cfg: e.cfg, ctx: ctx, out: out, total: len(targets), hosts: map[netip.Addr]*model.Host{}, sem: make(chan struct{}, e.cfg.Workers)}
	go s.run(targets)
	return out
}

type scan struct {
	cfg Config
	ctx context.Context
	out chan<- model.Event

	mu     sync.Mutex // guards the fields below and serialises sends on out
	hosts  map[netip.Addr]*model.Host
	probed int
	total  int
	alive  int

	sem    chan struct{}
	enrich sync.WaitGroup
}

func (s *scan) run(targets []netip.Addr) {
	start := time.Now()
	stopTicker := s.startTicker()

	err := s.cfg.Discoverer.Discover(s.ctx, targets, s)
	if err == nil {
		err = s.ctx.Err()
	}
	if err == nil {
		s.markDead(targets)
	}
	s.enrich.Wait()
	stopTicker()

	s.mu.Lock()
	if err == nil {
		s.probed = s.total
	}
	s.out <- s.progressLocked()
	s.mu.Unlock()
	s.out <- model.Done{Elapsed: time.Since(start), Err: err}
	close(s.out)
}

func (s *scan) startTicker() (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(s.cfg.Tick)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				s.mu.Lock()
				s.out <- s.progressLocked()
				s.mu.Unlock()
			case <-done:
				return
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

func (s *scan) progressLocked() model.Progress {
	return model.Progress{Probed: min(s.probed, s.total), Total: s.total, Alive: s.alive}
}

// Probed implements Sink.
func (s *scan) Probed(n int) {
	s.mu.Lock()
	s.probed += n
	s.mu.Unlock()
}

// Found implements Sink.
func (s *scan) Found(f Found) {
	s.mu.Lock()
	if h, seen := s.hosts[f.Addr]; seen {
		if len(h.MAC) == 0 && len(f.MAC) > 0 {
			s.setMACLocked(h, f.MAC)
			s.emitLocked(h)
		}
		s.mu.Unlock()
		return
	}
	h := &model.Host{Addr: f.Addr, Status: model.Alive, RTT: f.RTT, Method: f.Method}
	if len(f.MAC) > 0 {
		s.setMACLocked(h, f.MAC)
	}
	s.hosts[f.Addr] = h
	s.alive++
	s.emitLocked(h)
	s.enrich.Add(1)
	s.mu.Unlock()

	go s.enrichHost(f.Addr)
}

func (s *scan) setMACLocked(h *model.Host, mac net.HardwareAddr) {
	h.MAC = mac
	if s.cfg.Vendor != nil {
		h.Vendor = s.cfg.Vendor(mac)
	}
}

func (s *scan) emitLocked(h *model.Host) {
	s.out <- model.HostUpdate{Host: h.Clone()}
}

func (s *scan) update(addr netip.Addr, fn func(h *model.Host)) {
	s.mu.Lock()
	h := s.hosts[addr]
	fn(h)
	s.emitLocked(h)
	s.mu.Unlock()
}

func (s *scan) enrichHost(addr netip.Addr) {
	defer s.enrich.Done()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-s.ctx.Done():
		s.update(addr, func(h *model.Host) { h.Final = true })
		return
	}

	if s.cfg.MACLookup != nil {
		s.mu.Lock()
		missing := len(s.hosts[addr].MAC) == 0
		s.mu.Unlock()
		if missing {
			if mac := s.cfg.MACLookup(addr); len(mac) > 0 {
				s.update(addr, func(h *model.Host) {
					if len(h.MAC) == 0 {
						s.setMACLocked(h, mac)
					}
				})
			}
		}
	}

	var wg sync.WaitGroup
	if len(s.cfg.Resolvers) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if name := s.resolve(addr); name != "" {
				s.update(addr, func(h *model.Host) { h.Hostname = name })
			}
		}()
	}
	if s.cfg.Ports != nil && len(s.cfg.PortList) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if open := s.cfg.Ports.Scan(s.ctx, addr, s.cfg.PortList); len(open) > 0 {
				s.update(addr, func(h *model.Host) { h.Ports = open })
			}
		}()
	}
	wg.Wait()
	s.update(addr, func(h *model.Host) { h.Final = true })
}

// resolve runs all resolvers concurrently and returns the highest-priority
// non-empty answer.
func (s *scan) resolve(addr netip.Addr) string {
	names := make([]string, len(s.cfg.Resolvers))
	var wg sync.WaitGroup
	for i, r := range s.cfg.Resolvers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			names[i] = r.Resolve(s.ctx, addr)
		}()
	}
	wg.Wait()
	for _, n := range names {
		if n != "" {
			return n
		}
	}
	return ""
}

func (s *scan) markDead(targets []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range targets {
		if _, ok := s.hosts[a]; ok {
			continue
		}
		h := &model.Host{Addr: a, Status: model.Dead, Final: true}
		s.hosts[a] = h
		s.emitLocked(h)
	}
}
