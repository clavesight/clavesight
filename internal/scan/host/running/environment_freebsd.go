//go:build freebsd

package running

import (
	"bytes"
	"io"

	"golang.org/x/sys/unix"
)

// freebsdEnvironment opens the environment of a process.
//
// The kernel is asked (the sysctl kern.proc.env), which gives entries ended by
// a zero byte. "procstat -e" joins them with spaces, so that one variable's
// value could be taken for another.
func freebsdEnvironment(pid int) environmentOpener {
	return func() (io.Reader, func(), error) {
		environment, err := unix.SysctlRaw("kern.proc.env", pid)
		if err != nil {
			return nil, nil, err
		}
		// It can hold passwords, so it is wiped once read.
		return bytes.NewReader(environment), func() { clear(environment) }, nil
	}
}

// describeFreeBSD fills in the settings a process was started with. The folder it was
// started in is not read, so relative file names stay as they are.
func describeFreeBSD(pid int, process *Process, arguments []string, settings []StartSetting) {
	describeStart(process, process.Program, func() []string { return arguments }, freebsdEnvironment(pid), false, "", settings)
}
