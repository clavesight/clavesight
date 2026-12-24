//go:build freebsd

package running

// FreeBSD has no /proc by default, so the system's own tools are asked:
// "procstat -ab" (each process's program), "procstat -av" (what it has
// mapped), "procstat -ac" (arguments, kept only for Java servers) and
// "sockstat" (listening TCP sockets and bound UDP ones). They are run from
// fixed paths, never through a shell. Reading their output is in
// freebsdparse.go.

import (
	"context"
	"os"
	"os/exec"
	"time"
)

// Read lists the running programs.
func Read(settings []StartSetting) (Result, error) {
	run := func(program string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, program, args...)
		command.Env = []string{"LC_ALL=C"}
		output, err := command.Output()
		// procstat ends with an error when some processes are refused,
		// after listing the others.
		if err != nil && len(output) > 0 {
			err = nil
		}
		return string(output), err
	}
	programs, err := run("/usr/bin/procstat", "-ab")
	if err != nil {
		return Result{}, err
	}
	mappings, err := run("/usr/bin/procstat", "-av")
	if err != nil {
		return Result{}, err
	}
	// The programs again: one that has gone by now (such as the first
	// procstat itself) was not hidden from us.
	after, err := run("/usr/bin/procstat", "-ab")
	if err != nil {
		return Result{}, err
	}
	sockets, _ := run("/usr/bin/sockstat", "-46", "-l", "-P", "tcp") // without it, no ports
	datagrams, _ := run("/usr/bin/sockstat", "-46", "-l", "-P", "udp")
	// Command lines are read only for Java programs that listen; without
	// them the programs are still listed.
	arguments, _ := run("/usr/bin/procstat", "-ac")
	describe := func(pid int, process *Process, arguments []string) {
		describeFreeBSD(pid, process, arguments, settings)
	}
	return parseFreeBSDWithArguments(programs, mappings, after, sockets, datagrams, arguments, readJarClasses, describe, os.Getpid()), nil
}

// ReadContainer is not supported on this system.
func ReadContainer(int, []StartSetting) (Result, error) { return Result{}, ErrNotSupported }
