//go:build !windows

package results

import "os"

// openForAppend opens the results file for adding to, creating it if it is
// missing. A new file is readable only by its owner (0600): it lists every
// server scanned, its weaknesses and the software on each machine, which is
// what an attacker would look for. To let others read it, change the file's
// permissions afterwards; they are then left alone.
func openForAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
}
