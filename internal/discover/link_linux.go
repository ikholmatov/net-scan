package discover

import (
	"net"
	"time"

	"github.com/mdlayher/packet"
	"golang.org/x/sys/unix"

	"gitlab.com/ikholmatov/net-scan/internal/netif"
)

// packetLink is a raw AF_PACKET endpoint receiving only ARP frames.
type packetLink struct {
	c *packet.Conn
}

var broadcast = &packet.Addr{HardwareAddr: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}

// OpenLink opens an AF_PACKET socket on ifc. It fails with EPERM unless the
// process has CAP_NET_RAW (root, or `setcap cap_net_raw+ep net-scan`).
func OpenLink(ifc netif.Iface) (LinkConn, error) {
	nic, err := net.InterfaceByIndex(ifc.Index)
	if err != nil {
		return nil, err
	}
	c, err := packet.Listen(nic, packet.Raw, unix.ETH_P_ARP, nil)
	if err != nil {
		return nil, err
	}
	return &packetLink{c: c}, nil
}

func (l *packetLink) WriteFrame(b []byte) error {
	_, err := l.c.WriteTo(b, broadcast)
	return err
}

func (l *packetLink) ReadFrame(b []byte) (int, error) {
	n, _, err := l.c.ReadFrom(b)
	return n, err
}

func (l *packetLink) SetReadDeadline(t time.Time) error { return l.c.SetReadDeadline(t) }
func (l *packetLink) Close() error                      { return l.c.Close() }
