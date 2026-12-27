//go:build linux || darwin

package discover

import "runtime"

func platformMethods(o Options, m *Methods, s *Setup) {
	link, err := OpenLink(o.Iface)
	if err == nil && len(o.Iface.MAC) == 6 {
		s.Mode = ModeRaw
		s.closers = append(s.closers, link.Close)
		m.ARP = NewARP(link, o.Iface, o.Sweep)
		if raw := NewICMP(true, o.Sweep); raw.Check() == nil {
			m.ICMP = raw
		} else if dgram := NewICMP(false, o.Sweep); dgram.Check() == nil {
			m.ICMP = dgram
		}
		return
	}
	if link != nil {
		link.Close()
	}

	s.Mode = ModeUnprivileged
	switch {
	case len(o.Iface.MAC) != 6:
		s.Hint = o.Iface.Name + " has no Ethernet address; ARP unavailable"
	case runtime.GOOS == "linux":
		s.Hint = "run with sudo (or setcap cap_net_raw+ep) for ARP/MAC discovery"
	default:
		s.Hint = "run with sudo for ARP/MAC discovery"
	}
	if dgram := NewICMP(false, o.Sweep); dgram.Check() == nil {
		m.ICMP = dgram
	}
}
