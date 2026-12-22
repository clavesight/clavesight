// Package running lists the programs running on this machine: the files
// each has loaded (its program and libraries) and the TCP and UDP ports it
// listens on. The host scan uses it to tell cryptography that is in use from files
// that are only on the disk.
//
// Only paths, program names, port numbers, Java programs' command lines and the
// settings that checks ask for (start.go) are read, and no more of a command
// line or environment is kept: they can hold passwords.
//
// It is a snapshot. Something running is certainly used; something not
// running may still be used later (a nightly job, a command run by hand).
//
// Linux is read from /proc (linux.go), Windows through its own functions
// (windows.go) and FreeBSD with procstat and sockstat (freebsd.go). Other
// systems are not supported.
package running

import (
	"errors"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// Process and Result are what this package gives. They are defined apart
// from it, so that code which only looks at the list (package subject) does
// not depend on the code that reads it.
type (
	Process = processreport.Process
	Result  = processreport.Result
)

// ErrNotSupported means this operating system's processes are not read.
var ErrNotSupported = errors.New("listing running programs is not supported on this operating system")
