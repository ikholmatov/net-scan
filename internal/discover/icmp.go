//go:build !windows

package discover

import (
	"context"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"gitlab.com/ikholmatov/net-scan/internal/engine"
)

// ICMP sweeps targets with echo requests. Privileged uses a raw socket;
// unprivileged uses a datagram ICMP socket (macOS always, Linux when
// net.ipv4.ping_group_range allows it).
type ICMP struct {
	privileged bool
	opts       SweepOptions
}

func NewICMP(privileged bool, opts SweepOptions) *ICMP {
	return &ICMP{privileged: privileged, opts: opts}
}

func (d *ICMP) network() string {
	if d.privileged {
		return "ip4:icmp"
	}
	return "udp4"
}

// Check reports whether the socket type can be opened here.
func (d *ICMP) Check() error {
	c, err := icmp.ListenPacket(d.network(), "0.0.0.0")
	if err != nil {
		return err
	}
	return c.Close()
}

func (d *ICMP) Discover(ctx context.Context, targets []netip.Addr, sink engine.Sink) error {
	c, err := icmp.ListenPacket(d.network(), "0.0.0.0")
	if err != nil {
		return err
	}
	p := &icmpProber{conn: c, privileged: d.privileged, id: os.Getpid() & 0xffff, buf: make([]byte, 1500)}
	return sweep(ctx, targets, p, d.opts, sink, "icmp")
}

var icmpPayload = []byte("net-scan")

type icmpProber struct {
	conn       *icmp.PacketConn
	privileged bool
	id         int
	seq        int
	buf        []byte
}

func (p *icmpProber) send(a netip.Addr) error {
	p.seq++
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: p.id, Seq: p.seq & 0xffff, Data: icmpPayload},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return err
	}
	var dst net.Addr = &net.IPAddr{IP: a.AsSlice()}
	if !p.privileged {
		dst = &net.UDPAddr{IP: a.AsSlice()}
	}
	_, err = p.conn.WriteTo(b, dst)
	return err
}

func (p *icmpProber) recv(deadline time.Time) (netip.Addr, net.HardwareAddr, bool, error) {
	p.conn.SetReadDeadline(deadline)
	n, from, err := p.conn.ReadFrom(p.buf)
	if err != nil {
		return netip.Addr{}, nil, false, err
	}
	msg, err := icmp.ParseMessage(1, p.buf[:n])
	if err != nil || msg.Type != ipv4.ICMPTypeEchoReply {
		return netip.Addr{}, nil, false, nil
	}
	echo, ok := msg.Body.(*icmp.Echo)
	// Unprivileged Linux sockets rewrite the ID, so only check it on raw sockets.
	if !ok || (p.privileged && echo.ID != p.id) {
		return netip.Addr{}, nil, false, nil
	}
	var ip net.IP
	switch a := from.(type) {
	case *net.IPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, nil, false, nil
	}
	return addr.Unmap(), nil, true, nil
}

func (p *icmpProber) close() error { return p.conn.Close() }
