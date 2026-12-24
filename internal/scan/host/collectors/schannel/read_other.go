//go:build !windows

package schannel

// readSystem returns nil: SChannel exists only on Windows.
func readSystem(build int) *SChannel { return nil }
