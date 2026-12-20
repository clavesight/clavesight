//go:build !windows

package privatefile

import "os"

// Create makes a new file at path, open for adding to, that only its owner can
// read (0600). It fails if anything is there already, a link included, with an
// error that errors.Is reports as fs.ErrExist.
func Create(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
}
