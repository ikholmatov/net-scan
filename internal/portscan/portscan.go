// Package portscan implements a TCP connect scanner. It needs no privileges
// and works identically on every OS.
package portscan

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Result of a single TCP probe.
type Result struct {
	Responded bool // SYN-ACK or RST came back: the host is alive
	Open      bool // connection established
	RTT       time.Duration
}

// Probe attempts one TCP connection.
func Probe(ctx context.Context, ap netip.AddrPort, timeout time.Duration) Result {
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp4", ap.String())
	rtt := time.Since(start)
	if err == nil {
		c.Close()
		return Result{Responded: true, Open: true, RTT: rtt}
	}
	if isRefused(err) {
		return Result{Responded: true, RTT: rtt}
	}
	return Result{}
}

// Scanner scans ports with a global cap on concurrent connection attempts,
// shared across all hosts being scanned.
type Scanner struct {
	sem     chan struct{}
	timeout func(netip.Addr) time.Duration
}

// New creates a Scanner allowing at most concurrency simultaneous connects.
// timeout chooses the connect timeout per host (e.g. shorter on the LAN).
func New(concurrency int, timeout func(netip.Addr) time.Duration) *Scanner {
	return &Scanner{sem: make(chan struct{}, max(concurrency, 1)), timeout: timeout}
}

// Scan returns the open ports among list, ascending.
func (s *Scanner) Scan(ctx context.Context, addr netip.Addr, list []int) []int {
	var (
		mu   sync.Mutex
		open []int
		wg   sync.WaitGroup
	)
	timeout := s.timeout(addr)
loop:
	for _, port := range list {
		select {
		case s.sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func() {
			defer func() { <-s.sem; wg.Done() }()
			if Probe(ctx, netip.AddrPortFrom(addr, uint16(port)), timeout).Open {
				mu.Lock()
				open = append(open, port)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	slices.Sort(open)
	return open
}
