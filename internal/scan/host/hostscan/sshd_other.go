//go:build !windows

package hostscan

// sshdServiceProgram is only needed on Windows (sshd_windows.go).
func sshdServiceProgram() string { return "" }
