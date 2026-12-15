//go:build !windows

package openssh

// sshdServiceProgram is only needed on Windows (sshd_windows.go).
func sshdServiceProgram() string { return "" }
