// Package running lists the programs running on this machine: the files
// each has loaded (its program and libraries) and the TCP ports it listens
// on. The host scan uses it to tell cryptography that is in use from files
// that are only on the disk.
//
// Only paths, program names and port numbers are read. Command lines are
// not: they can hold passwords.
//
// It is a snapshot. Something running is certainly used; something not
// running may still be used later (a nightly job, a command run by hand).
//
// Linux is read from /proc (linux.go), Windows through its own functions
// (windows.go) and FreeBSD with procstat and sockstat (freebsd.go). Other
// systems are not supported.
package running

import "errors"

// Process is one running program.
type Process struct {
	Program string   // the program file's full path
	Files   []string // the files it has loaded (not always the program itself)

	// Replaced lists files it has loaded that have since been replaced or
	// removed on disk (by an update): it runs the old copy until restarted.
	// Linux only.
	Replaced []string

	// ReplacedCopies says, for each file in Replaced, a path from which the
	// copy it is still running can be read, if the system offers one
	// (Linux's /proc/<pid>/map_files, which only root can open).
	ReplacedCopies map[string]string

	// Ports are the TCP ports it listens on for other machines (not those
	// listening only on 127.0.0.1 or ::1).
	Ports []int
}

// Result is what could be seen.
type Result struct {
	Processes []Process

	// KernelPorts are the ports Windows itself listens on (HTTP.sys, which
	// IIS and others use, is in the kernel's "System" process 4, which is
	// not a program and so not in Processes).
	KernelPorts []int

	// Hidden counts processes whose files could not be read, normally
	// because the scan was not run as root or administrator.
	Hidden int

	// Protected counts Windows' protected processes, which not even an
	// administrator may read.
	Protected int

	// Containers counts processes with their own filesystem (containers,
	// and similar). Their paths mean different files, so they are left out.
	Containers int
}

// ErrNotSupported means this operating system's processes are not read.
var ErrNotSupported = errors.New("listing running programs is not supported on this operating system")
