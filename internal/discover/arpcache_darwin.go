package discover

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// loadSystemARP reads the kernel's link-layer routes (what `arp -an` shows).
func loadSystemARP() (map[netip.Addr]net.HardwareAddr, error) {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, unix.RTF_LLINFO)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]net.HardwareAddr{}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || len(rm.Addrs) < 2 {
			continue
		}
		dst, ok := rm.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		la, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		if !ok || len(la.Addr) != 6 {
			continue
		}
		mac := net.HardwareAddr(append([]byte(nil), la.Addr...))
		if isZeroMAC(mac) {
			continue
		}
		out[netip.AddrFrom4(dst.IP)] = mac
	}
	return out, nil
}
