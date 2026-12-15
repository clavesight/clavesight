//go:build !windows

package hostscan

import "os"

// administrator says whether clavesight is running as root, which can
// read every file on the machine.
func administrator() string {
	switch os.Geteuid() {
	case 0:
		return "yes"
	case -1:
		return "unknown" // a system without user IDs
	}
	return "no"
}
