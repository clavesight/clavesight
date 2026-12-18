package hostscan

import (
	"golang.org/x/sys/windows"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// administrator says whether clavesight is running "as administrator"
// (an elevated process), which some registry keys and folders need.
func administrator() scalar.Tri {
	if windows.GetCurrentProcessToken().IsElevated() {
		return scalar.Yes
	}
	return scalar.No
}
