//go:build linux

package running

import (
	"io"
	"os"
)

// readGODEBUG gives the GODEBUG setting in the environment of the process in a
// /proc folder, or "" if there is none. It first checks that the process runs
// a Go program; unread means it does, and its environment could not be opened.
func readGODEBUG(folder string) (setting string, unread bool) {
	if !isGoFile(folder + "/exe") {
		return "", false
	}
	file, err := os.Open(folder + "/environ")
	if err != nil {
		return "", true
	}
	defer file.Close()
	return godebugOf(io.LimitReader(file, maxEnvironment), false), false
}
