//go:build windows

package schannel

import "github.com/clavesight/clavesight/internal/scan/host/sysconfig"

// readSystem reads SChannel's settings from this machine's registry, for
// its Windows build.
func readSystem(build int) *SChannel {
	return ReadSChannel(sysconfig.SystemRegistry(), build)
}
