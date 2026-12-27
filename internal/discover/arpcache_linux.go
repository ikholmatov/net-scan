package discover

import (
	"net"
	"net/netip"
	"os"
)

func loadSystemARP() (map[netip.Addr]net.HardwareAddr, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseProcNetARP(f), nil
}
