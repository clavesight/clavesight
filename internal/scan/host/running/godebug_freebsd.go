//go:build freebsd

package running

import (
	"bytes"

	"golang.org/x/sys/unix"
)

// readGODEBUG gives the GODEBUG setting in the environment of a process, or ""
// if there is none. It first checks that the program is a Go program; unread
// means it is, and its environment could not be read.
//
// The kernel is asked (the sysctl kern.proc.env), which gives entries ended by
// a zero byte. "procstat -e" joins them with spaces, so that one variable's
// value could be taken for another.
func readGODEBUG(pid int, program string) (setting string, unread bool) {
	if !isGoFile(program) {
		return "", false
	}
	environment, err := unix.SysctlRaw("kern.proc.env", pid)
	if err != nil {
		return "", true
	}
	defer clear(environment) // it can hold passwords
	return godebugOf(bytes.NewReader(environment), false), false
}
