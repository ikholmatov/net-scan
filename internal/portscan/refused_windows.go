//go:build windows

package portscan

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

func isRefused(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == windows.WSAECONNREFUSED
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}
