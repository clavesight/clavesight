//go:build linux

package running

import "strconv"

// readProcessMode reads a process's MODE by this system's means, for
// the test.
func readProcessMode(pid int, program string) (string, bool) {
	process := Process{Program: program}
	describeStart(&process, program, func() []string { return nil }, linuxEnvironment("/proc/"+strconv.Itoa(pid)), false, "", testSettings)
	return process.Settings["MODE"], process.EnvironmentUnread
}
