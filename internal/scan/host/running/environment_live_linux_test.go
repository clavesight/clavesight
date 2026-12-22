//go:build linux

package running

import "strconv"

// readProcessGODEBUG reads a process's GODEBUG by this system's means, for
// the test.
func readProcessGODEBUG(pid int, program string) (string, bool) {
	process := Process{Program: program}
	describeRuntime(&process, program, nil, linuxEnvironment("/proc/"+strconv.Itoa(pid)), false, "")
	return process.GODEBUG, process.EnvironmentUnread
}
