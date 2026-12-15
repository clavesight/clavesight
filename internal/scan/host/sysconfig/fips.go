package sysconfig

import (
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// FIPS mode values.
const (
	FIPSOn      = "on"
	FIPSOff     = "off"
	FIPSUnknown = "unknown"
)

// fipsFile is where the Linux kernel says whether it was started in FIPS
// mode. In a container this shows the host machine's kernel.
const fipsFile = "/proc/sys/crypto/fips_enabled"

// ReadFIPS says whether the system runs in FIPS mode: "on", "off", or
// "unknown" (not Linux, or the file cannot be read).
func ReadFIPS(root string) string {
	data, err := regularfile.Read(filepath.Join(root, fipsFile))
	if err != nil {
		return FIPSUnknown
	}
	switch strings.TrimSpace(string(data)) {
	case "1":
		return FIPSOn
	case "0":
		return FIPSOff
	}
	return FIPSUnknown
}
