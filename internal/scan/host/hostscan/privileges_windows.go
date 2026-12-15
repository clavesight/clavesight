package hostscan

import "golang.org/x/sys/windows"

// administrator says whether clavesight is running "as administrator"
// (an elevated process), which some registry keys and folders need.
func administrator() string {
	if windows.GetCurrentProcessToken().IsElevated() {
		return "yes"
	}
	return "no"
}
