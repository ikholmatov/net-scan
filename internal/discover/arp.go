package discover

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
	"gitlab.com/ikholmatov/net-scan/internal/netif"
)

// LinkConn sends and receives raw Ethernet frames on one interface.
type LinkConn interface {
	WriteFrame(frame []byte) error
	ReadFrame(buf []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// ARP discovers hosts on the local subnet with broadcast ARP requests. A
// reply is decisive: it works even when the host firewalls ICMP and TCP.
type ARP struct {
	conn LinkConn
	ifc  netif.Iface
	opts SweepOptions
}

func NewARP(conn LinkConn, ifc netif.Iface, opts SweepOptions) *ARP {
	return &ARP{conn: conn, ifc: ifc, opts: opts}
}

func (a *ARP) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	p := &arpProber{conn: a.conn, req: arpRequest(a.ifc.MAC, a.ifc.Addr), buf: make([]byte, 65536)}
	return sweep(ctx, targets, p, a.opts, sink, "arp")
}

const (
	ethHdrLen   = 14
	arpFrameLen = ethHdrLen + 28
	minFrameLen = 60 // Ethernet minimum without FCS; some drivers don't pad
	offTargetIP = ethHdrLen + 24
)

// arpRequest builds a broadcast "who-has" template; the target IP is patched
// in per send.
func arpRequest(srcMAC net.HardwareAddr, srcIP netip.Addr) []byte {
	f := make([]byte, minFrameLen)
	copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0806) // EtherType ARP
	a := f[ethHdrLen:]
	binary.BigEndian.PutUint16(a[0:2], 1)      // HTYPE Ethernet
	binary.BigEndian.PutUint16(a[2:4], 0x0800) // PTYPE IPv4
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], 1) // request
	copy(a[8:14], srcMAC)
	ip := srcIP.As4()
	copy(a[14:18], ip[:])
	// a[18:24] target MAC left zero
	return f
}

type arpProber struct {
	conn LinkConn
	req  []byte
	buf  []byte
}

func (p *arpProber) send(a netip.Addr) error {
	ip := a.As4()
	copy(p.req[offTargetIP:offTargetIP+4], ip[:])
	return p.conn.WriteFrame(p.req)
}

func (p *arpProber) recv(deadline time.Time) (netip.Addr, net.HardwareAddr, bool, error) {
	p.conn.SetReadDeadline(deadline)
	n, err := p.conn.ReadFrame(p.buf)
	if err != nil {
		return netip.Addr{}, nil, false, err
	}
	addr, mac, ok := parseARPReply(p.buf[:n])
	return addr, mac, ok, nil
}

func (p *arpProber) close() error { return nil } // conn is owned by the caller

// parseARPReply extracts the sender of an Ethernet/IPv4 ARP reply.
func parseARPReply(f []byte) (netip.Addr, net.HardwareAddr, bool) {
	if len(f) < arpFrameLen || binary.BigEndian.Uint16(f[12:14]) != 0x0806 {
		return netip.Addr{}, nil, false
	}
	a := f[ethHdrLen:]
	if binary.BigEndian.Uint16(a[0:2]) != 1 || binary.BigEndian.Uint16(a[2:4]) != 0x0800 ||
		a[4] != 6 || a[5] != 4 || binary.BigEndian.Uint16(a[6:8]) != 2 {
		return netip.Addr{}, nil, false
	}
	mac := make(net.HardwareAddr, 6)
	copy(mac, a[8:14])
	return netip.AddrFrom4([4]byte(a[14:18])), mac, true
}
