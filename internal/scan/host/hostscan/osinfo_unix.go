//go:build !windows && !darwin

package hostscan

import (
	"errors"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// operatingSystem reads the operating system's name and version from
// os-release, which Linux distributions and FreeBSD (13 and later) have.
// /etc/os-release is the usual place; /usr/lib/os-release is where the
// file itself lives on some systems.
func operatingSystem() (osInfo, error) {
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		data, err := regularfile.Read(path)
		if err == nil {
			return parseOSRelease(string(data)), nil
		}
	}
	return osInfo{}, errors.New("no /etc/os-release or /usr/lib/os-release")
}
