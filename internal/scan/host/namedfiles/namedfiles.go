// Package namedfiles gives the settings files that this machine's running services were told
// of when they were started, to what reads settings before the disks are searched.
//
// The running programs are read for the report only after that search, so they are read here
// once more, for these names alone. What the collectors make of the names is then known when
// the search leaves out what is in the report already.
package namedfiles

import (
	"runtime"

	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
)

// slot keeps the names, so that the programs are read once however many ask.
var slot = subject.NewSlot[serviceconf.Named]("named settings files")

// read is running.Read, but for the tests.
var read = running.Read

// Here gives the names. root is where the scan reads the system's files from: there are no
// names unless that is this machine itself, and none on Windows, where these services have
// their settings elsewhere. If the programs cannot be read there are none
// either, and the reading of them for the report says so.
func Here(work *subject.Workspace, root string) serviceconf.Named {
	if root != "/" || runtime.GOOS == "windows" {
		return nil
	}
	named, known := slot.Kept(work)
	if !known {
		if result, err := read(serviceconf.NamedSettings()); err == nil {
			named = serviceconf.NamedIn(result.Processes)
		}
		slot.Keep(work, named)
	}
	return named
}
