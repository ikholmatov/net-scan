//go:build windows

package discover

func isNoBuffer(error) bool { return false }
