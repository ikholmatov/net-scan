// Package netif enumerates IPv4 interfaces and picks the default one.
package netif

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// Iface is one IPv4 address bound to a network interface.
type Iface struct {
	Name     string
	Index    int
	MAC      net.HardwareAddr
	Addr     netip.Addr
	Prefix   netip.Prefix // masked
	Up       bool
	Loopback bool
}

// Contains reports whether a is on this interface's subnet (reachable by ARP).
func (i Iface) Contains(a netip.Addr) bool { return i.Prefix.Contains(a) }

// maxScanBits is the widest subnet scanned by default (/16 = 65k hosts).
const maxScanBits = 16

// ScanPrefix is the default target for this interface: its subnet, clamped
// to a /16 around its own address for very large networks.
func (i Iface) ScanPrefix() netip.Prefix {
	if i.Prefix.Bits() >= maxScanBits {
		return i.Prefix
	}
	return netip.PrefixFrom(i.Addr, maxScanBits).Masked()
}

func (i Iface) String() string {
	return fmt.Sprintf("%s %s/%d", i.Name, i.Addr, i.Prefix.Bits())
}

// List returns every IPv4 address on every interface.
func List() ([]Iface, error) {
	nics, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Iface
	for _, nic := range nics {
		addrs, err := nic.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() {
				continue
			}
			ones, _ := ipn.Mask.Size()
			out = append(out, Iface{
				Name:     nic.Name,
				Index:    nic.Index,
				MAC:      nic.HardwareAddr,
				Addr:     ip,
				Prefix:   netip.PrefixFrom(ip, ones).Masked(),
				Up:       nic.Flags&net.FlagUp != 0,
				Loopback: nic.Flags&net.FlagLoopback != 0,
			})
		}
	}
	return out, nil
}

// Default returns the interface carrying the default route.
func Default() (Iface, error) {
	list, err := List()
	if err != nil {
		return Iface{}, err
	}
	return pick(list, outboundAddr())
}

// ByName returns the first IPv4 address of the named interface.
func ByName(name string) (Iface, error) {
	list, err := List()
	if err != nil {
		return Iface{}, err
	}
	for _, i := range list {
		if i.Name == name {
			return i, nil
		}
	}
	return Iface{}, fmt.Errorf("interface %q not found or has no IPv4 address", name)
}

// ForTarget returns the interface whose subnet contains a, if any.
func ForTarget(list []Iface, a netip.Addr) (Iface, bool) {
	for _, i := range list {
		if i.Up && !i.Loopback && i.Contains(a) {
			return i, true
		}
	}
	return Iface{}, false
}

// outboundAddr finds the source address the OS would use for the internet.
// Connecting a UDP socket sends no packets.
func outboundAddr() netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9") // TEST-NET-1; routed via default route
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr()
}

func pick(list []Iface, local netip.Addr) (Iface, error) {
	if local.IsValid() {
		for _, i := range list {
			if i.Addr == local {
				return i, nil
			}
		}
	}
	for _, i := range list {
		if i.Up && !i.Loopback && i.Prefix.Bits() < 32 {
			return i, nil
		}
	}
	return Iface{}, errors.New("no usable IPv4 interface found")
}
