//go:build !linux && !darwin

package discover

import (
	"errors"
	"net"
	"net/netip"
)

func loadSystemARP() (map[netip.Addr]net.HardwareAddr, error) {
	return nil, errors.New("ARP cache not supported on this OS")
}
