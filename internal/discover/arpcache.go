package discover

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ARPCache reads MAC addresses from the OS neighbour table. In unprivileged
// mode our TCP/ICMP probes populate it as a side effect.
type ARPCache struct {
	MinRefresh time.Duration

	mu     sync.Mutex
	table  map[netip.Addr]net.HardwareAddr
	loaded time.Time
	load   func() (map[netip.Addr]net.HardwareAddr, error)
}

// NewARPCache returns a cache backed by the platform's neighbour table.
func NewARPCache() *ARPCache {
	return &ARPCache{MinRefresh: 200 * time.Millisecond, load: loadSystemARP}
}

// Lookup returns the cached MAC for a, reloading the OS table on a miss at
// most once per MinRefresh.
func (c *ARPCache) Lookup(a netip.Addr) net.HardwareAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if mac, ok := c.table[a]; ok {
		return mac
	}
	if !c.loaded.IsZero() && time.Since(c.loaded) < c.MinRefresh {
		return nil
	}
	c.loaded = time.Now()
	if t, err := c.load(); err == nil {
		c.table = t
	}
	return c.table[a]
}

// parseProcNetARP parses Linux /proc/net/arp.
func parseProcNetARP(r io.Reader) map[netip.Addr]net.HardwareAddr {
	out := map[netip.Addr]net.HardwareAddr{}
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[2] == "0x0" {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		mac, err := net.ParseMAC(f[3])
		if err != nil || isZeroMAC(mac) {
			continue
		}
		out[ip] = mac
	}
	return out
}

func isZeroMAC(m net.HardwareAddr) bool {
	for _, b := range m {
		if b != 0 {
			return false
		}
	}
	return true
}
