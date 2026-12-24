//go:build windows

package running

// readProcessMode reads a process's MODE by this system's means, for
// the test.
func readProcessMode(pid int, program string) (string, bool) {
	process := Process{Program: program}
	describeStart(&process, program, func() []string { return nil }, windowsEnvironment(uint32(pid)), true, "", testSettings)
	return process.Settings["MODE"], process.EnvironmentUnread
}
