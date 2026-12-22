//go:build windows

package running

// readProcessGODEBUG reads a process's GODEBUG by this system's means, for
// the test.
func readProcessGODEBUG(pid int, program string) (string, bool) {
	process := Process{Program: program}
	describeRuntime(&process, program, nil, windowsEnvironment(uint32(pid)), true, "")
	return process.GODEBUG, process.EnvironmentUnread
}
