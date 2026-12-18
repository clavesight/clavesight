//go:build !windows

package hostscan

import (
	"os"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// administrator says whether clavesight is running as root, which can
// read every file on the machine.
func administrator() scalar.Tri {
	switch os.Geteuid() {
	case 0:
		return scalar.Yes
	case -1:
		return scalar.Unknown // a system without user IDs
	}
	return scalar.No
}
