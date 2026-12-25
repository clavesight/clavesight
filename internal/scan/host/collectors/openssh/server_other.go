//go:build !windows

package openssh

import (
	"runtime"

	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// sshdServiceProgram is only needed on Windows (server_windows.go).
func sshdServiceProgram() string { return "" }

// sshdStarts says whether the server is set to start (see opensshreport.Server).
func sshdStarts(root, program string) string {
	return sysconfig.SSHDStarts(root, runtime.GOOS, program)
}
