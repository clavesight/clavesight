//go:build linux

package running

import "strconv"

// readProcessGODEBUG is this system's readGODEBUG, for the test.
func readProcessGODEBUG(pid int, program string) (string, bool) {
	return readGODEBUG("/proc/" + strconv.Itoa(pid))
}
