//go:build !windows

package discover

import (
	"errors"
	"syscall"
)

func isNoBuffer(err error) bool { return errors.Is(err, syscall.ENOBUFS) }
