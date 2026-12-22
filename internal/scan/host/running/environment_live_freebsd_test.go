//go:build freebsd

package running

// readProcessGODEBUG reads a process's GODEBUG by this system's means, for
// the test.
func readProcessGODEBUG(pid int, program string) (string, bool) {
	process := Process{Program: program}
	describeFreeBSD(pid, &process, nil)
	return process.GODEBUG, process.EnvironmentUnread
}
