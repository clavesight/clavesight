// Package regularfile opens files only if they are ordinary files.
//
// The host scan reads files whose names it knows or finds, and any of them
// could turn out to be a named pipe. Opening a named pipe waits until
// something writes to it, which would stop the scan for good. So the kind of
// file is checked before it is opened.
package regularfile

import (
	"fmt"
	"os"
)

// Check gives an error unless path is an ordinary file (or a link to one).
// A file that does not exist gives the usual error, so os.IsNotExist works.
func Check(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not an ordinary file", path)
	}
	return nil
}

// Read reads a whole file, if it is an ordinary one.
func Read(path string) ([]byte, error) {
	if err := Check(path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}
