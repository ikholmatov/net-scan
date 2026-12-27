package discover

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
	"gitlab.com/ikholmatov/net-scan/internal/netif"
)

var ourMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}

// fakeLink answers ARP requests for present hosts, like a LAN would.
type fakeLink struct {
	mu        sync.Mutex
	present   map[netip.Addr]net.HardwareAddr
	dropFirst map[netip.Addr]bool // swallow the first request (packet loss)
	requests  map[netip.Addr]int
	frames    chan []byte
	deadline  time.Time
}

func newFakeLink(present map[netip.Addr]net.HardwareAddr) *fakeLink {
	return &fakeLink{present: present, dropFirst: map[netip.Addr]bool{}, requests: map[netip.Addr]int{}, frames: make(chan []byte, 1024)}
}

func (f *fakeLink) WriteFrame(b []byte) error {
	pkt := gopacket.NewPacket(b, layers.LayerTypeEthernet, gopacket.Default)
	eth, _ := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	arp, _ := pkt.Layer(layers.LayerTypeARP).(*layers.ARP)
	if eth == nil || arp == nil || arp.Operation != layers.ARPRequest {
		return nil
	}
	if eth.DstMAC.String() != "ff:ff:ff:ff:ff:ff" || net.HardwareAddr(arp.SourceHwAddress).String() != ourMAC.String() {
		panic("malformed ARP request: " + eth.DstMAC.String())
	}
	ip, _ := netip.AddrFromSlice(arp.DstProtAddress)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests[ip]++
	mac, ok := f.present[ip]
	if !ok {
		return nil
	}
	if f.dropFirst[ip] {
		delete(f.dropFirst, ip)
		return nil
	}
	f.frames <- arpReply(ip, mac, netip.AddrFrom4([4]byte(arp.SourceProtAddress)))
	return nil
}

func arpReply(from netip.Addr, mac net.HardwareAddr, to netip.Addr) []byte {
	buf := gopacket.NewSerializeBuffer()
	src := from.As4()
	dst := to.As4()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{},
		&layers.Ethernet{SrcMAC: mac, DstMAC: ourMAC, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
			Operation: layers.ARPReply, SourceHwAddress: mac, SourceProtAddress: src[:], DstHwAddress: ourMAC, DstProtAddress: dst[:]}); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func (f *fakeLink) ReadFrame(b []byte) (int, error) {
	f.mu.Lock()
	dl := f.deadline
	f.mu.Unlock()
	select {
	case fr := <-f.frames:
		return copy(b, fr), nil
	case <-time.After(time.Until(dl)):
		return 0, os.ErrDeadlineExceeded
	}
}

func (f *fakeLink) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	f.deadline = t
	f.mu.Unlock()
	return nil
}

func (f *fakeLink) Close() error { return nil }

type recSink struct {
	mu     sync.Mutex
	found  map[netip.Addr]engine.Found
	probed int
}

func newRecSink() *recSink { return &recSink{found: map[netip.Addr]engine.Found{}} }

func (s *recSink) Found(f engine.Found) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.found[f.Addr]; dup {
		panic("duplicate Found for " + f.Addr.String())
	}
	s.found[f.Addr] = f
}

func (s *recSink) Probed(n int) { s.mu.Lock(); s.probed += n; s.mu.Unlock() }

var lan = netif.Iface{Name: "en0", MAC: ourMAC, Addr: netip.MustParseAddr("192.168.1.2"), Prefix: netip.MustParsePrefix("192.168.1.0/24"), Up: true}

func fastOpts() SweepOptions {
	return SweepOptions{Retries: 1, RetryGap: 20 * time.Millisecond, Grace: 100 * time.Millisecond}
}

func TestARPSweepFindsPresentHosts(t *testing.T) {
	pi := net.HardwareAddr{0xb8, 0x27, 0xeb, 1, 2, 3}
	h10, h11, h12 := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.11"), netip.MustParseAddr("192.168.1.12")
	link := newFakeLink(map[netip.Addr]net.HardwareAddr{h10: pi, h12: pi})
	link.dropFirst[h12] = true
	// noise that must be ignored: a reply from an address we never asked about
	link.frames <- arpReply(netip.MustParseAddr("192.168.1.99"), pi, lan.Addr)

	sink := newRecSink()
	err := NewARP(link, lan, fastOpts()).Discover(context.Background(), []netip.Addr{h10, h11, h12}, sink)
	if err != nil {
		t.Fatal(err)
	}

	if len(sink.found) != 2 {
		t.Fatalf("found %v, want h10 and h12", sink.found)
	}
	if f := sink.found[h10]; f.MAC.String() != pi.String() || f.Method != "arp" {
		t.Fatalf("h10 = %+v", f)
	}
	if _, ok := sink.found[h12]; !ok {
		t.Fatal("h12 should be found by the retry after packet loss")
	}
	if sink.probed != 3 {
		t.Fatalf("probed = %d, want 3", sink.probed)
	}
	if link.requests[h10] != 1 {
		t.Fatalf("answered host must not be re-probed, got %d requests", link.requests[h10])
	}
	if link.requests[h11] != 2 {
		t.Fatalf("silent host should be retried once, got %d requests", link.requests[h11])
	}
}

func TestARPSweepRespectsRate(t *testing.T) {
	targets := make([]netip.Addr, 50)
	for i := range targets {
		targets[i] = netip.AddrFrom4([4]byte{192, 168, 1, byte(10 + i)})
	}
	opts := fastOpts()
	opts.Retries = 0
	opts.Rate = 500 // 50 packets ≈ 100ms at 500pps
	start := time.Now()
	if err := NewARP(newFakeLink(nil), lan, opts).Discover(context.Background(), targets, newRecSink()); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start) - opts.Grace; el < 70*time.Millisecond {
		t.Fatalf("50 packets at 500pps took %v; rate limit not applied", el)
	}
}

func TestARPSweepCancel(t *testing.T) {
	targets := make([]netip.Addr, 200)
	for i := range targets {
		targets[i] = netip.AddrFrom4([4]byte{192, 168, 1, byte(i)})
	}
	opts := fastOpts()
	opts.Rate = 100 // would take 2s+
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := NewARP(newFakeLink(nil), lan, opts).Discover(ctx, targets, newRecSink())
	if err == nil {
		t.Fatal("expected context error")
	}
	if el := time.Since(start); el > 600*time.Millisecond {
		t.Fatalf("cancel took %v", el)
	}
}
