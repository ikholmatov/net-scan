package discover

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/time/rate"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

// Windows has no raw ARP socket without Npcap, but iphlpapi offers blocking
// SendARP and IcmpSendEcho calls that need no admin rights. We fan them out
// over a worker pool.

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procSendARP         = iphlpapi.NewProc("SendARP")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
)

// ipAddr converts to the IPAddr (in_addr in network order) Win32 expects.
func ipAddr(a netip.Addr) uintptr {
	b := a.As4()
	return uintptr(binary.LittleEndian.Uint32(b[:]))
}

// pool runs fn for each target on n workers, honouring rate and ctx.
func pool(ctx context.Context, targets []netip.Addr, n, pps int, fn func(worker any, a netip.Addr), newWorker func() any, closeWorker func(any)) error {
	var lim *rate.Limiter
	if pps > 0 {
		lim = rate.NewLimiter(rate.Limit(pps), max(1, pps/200))
	}
	jobs := make(chan netip.Addr)
	var wg sync.WaitGroup
	for range max(n, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var w any
			if newWorker != nil {
				w = newWorker()
				defer closeWorker(w)
			}
			for a := range jobs {
				fn(w, a)
			}
		}()
	}
	var err error
	for _, a := range targets {
		if lim != nil {
			if err = lim.Wait(ctx); err != nil {
				break
			}
		}
		select {
		case jobs <- a:
		case <-ctx.Done():
			err = ctx.Err()
		}
		if err != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	return err
}

// NativeARP resolves local-subnet targets with SendARP.
type NativeARP struct {
	Workers int
	Rate    int
}

func (d *NativeARP) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	return pool(ctx, targets, d.Workers, d.Rate, func(_ any, a netip.Addr) {
		defer sink.Probed(1)
		var mac [8]byte
		size := uint32(len(mac))
		start := time.Now()
		r, _, _ := procSendARP.Call(ipAddr(a), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&size)))
		if r != 0 || size < 6 {
			return
		}
		hw := make(net.HardwareAddr, 6)
		copy(hw, mac[:6])
		if isZeroMAC(hw) {
			return
		}
		sink.Found(engine.Found{Addr: a, MAC: hw, RTT: time.Since(start), Method: "arp"})
	}, nil, nil)
}

// NativeICMP pings targets with IcmpSendEcho.
type NativeICMP struct {
	Workers int
	Rate    int
	Retries int
	Timeout time.Duration
}

const icmpReplySize = 256 // > sizeof(ICMP_ECHO_REPLY) + payload + 8

func (d *NativeICMP) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	timeoutMs := uintptr(max(d.Timeout/time.Millisecond, 1))
	return pool(ctx, targets, d.Workers, d.Rate, func(w any, a netip.Addr) {
		defer sink.Probed(1)
		h := w.(uintptr)
		if h == 0 || h == uintptr(windows.InvalidHandle) {
			return
		}
		var reply [icmpReplySize]byte
		for try := 0; try <= d.Retries && ctx.Err() == nil; try++ {
			n, _, _ := procIcmpSendEcho.Call(h, ipAddr(a),
				uintptr(unsafe.Pointer(&icmpPayload[0])), uintptr(len(icmpPayload)), 0,
				uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), timeoutMs)
			if n == 0 {
				continue
			}
			// ICMP_ECHO_REPLY: Address u32 | Status u32 | RoundTripTime u32 | …
			if binary.LittleEndian.Uint32(reply[4:8]) != 0 { // IP_SUCCESS
				continue
			}
			rtt := time.Duration(binary.LittleEndian.Uint32(reply[8:12])) * time.Millisecond
			sink.Found(engine.Found{Addr: a, RTT: rtt, Method: "icmp"})
			return
		}
	}, func() any {
		h, _, _ := procIcmpCreateFile.Call()
		return h
	}, func(w any) {
		if h := w.(uintptr); h != 0 && h != uintptr(windows.InvalidHandle) {
			procIcmpCloseHandle.Call(h)
		}
	})
}

var icmpPayload = []byte("net-scan")
