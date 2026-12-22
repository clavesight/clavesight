//go:build windows

package running

// readProcessGODEBUG is this system's readGODEBUG, for the test.
func readProcessGODEBUG(pid int, program string) (string, bool) {
	return readGODEBUG(uint32(pid), program)
}
