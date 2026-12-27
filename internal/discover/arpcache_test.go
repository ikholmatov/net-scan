package discover

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const procNetARP = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.77     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.20     0x1         0x2         B8:27:EB:01:02:03     *        eth0
`

func TestParseProcNetARP(t *testing.T) {
	tbl := parseProcNetARP(strings.NewReader(procNetARP))
	if len(tbl) != 2 {
		t.Fatalf("got %d entries, want 2 (incomplete entry skipped): %v", len(tbl), tbl)
	}
	if got := tbl[netip.MustParseAddr("192.168.1.20")].String(); got != "b8:27:eb:01:02:03" {
		t.Fatalf("MAC = %s", got)
	}
}

func TestARPCacheRefreshesOnMissAtMostEveryInterval(t *testing.T) {
	loads := 0
	a := netip.MustParseAddr("10.0.0.1")
	mac := net.HardwareAddr{1, 2, 3, 4, 5, 6}
	table := map[netip.Addr]net.HardwareAddr{}
	c := &ARPCache{MinRefresh: 50 * time.Millisecond, load: func() (map[netip.Addr]net.HardwareAddr, error) {
		loads++
		return table, nil
	}}

	if c.Lookup(a) != nil || loads != 1 {
		t.Fatalf("first lookup: loads=%d", loads)
	}
	table = map[netip.Addr]net.HardwareAddr{a: mac}
	if c.Lookup(a) != nil || loads != 1 {
		t.Fatalf("lookup within interval must use cached table: loads=%d", loads)
	}
	time.Sleep(60 * time.Millisecond)
	if got := c.Lookup(a); got.String() != mac.String() || loads != 2 {
		t.Fatalf("after interval: got %v loads=%d", got, loads)
	}
	if c.Lookup(a) == nil || loads != 2 {
		t.Fatalf("hit must not reload: loads=%d", loads)
	}
}
