// Package regularfile reads files of the machine being scanned, safely.
//
// The host scan reads files whose names it knows or finds, and whoever
// controls such a file (a user, or a container) must not be able to stop or
// mislead the scan with it:
//
//   - it could be a named pipe, and opening one waits until something writes
//     to it, so the kind of file is checked before and after opening, and
//     the opening never waits;
//   - it could be enormous, so reading stops at a limit;
//   - in a running container it could be swapped for a link to one of this
//     machine's files, so those are opened without leaving the container.
package regularfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

// MaxRead is the most Read will take into memory: far more than any file the
// scan reads whole (settings, keys, lists of certificates) should be.
const MaxRead = 64 << 20

// ErrTooLarge is the error for a file over the limit.
var ErrTooLarge = errors.New("larger than the limit")

// MaxProgram is the limit for the few readers that search a whole program
// for something built into it (with ReadLimit): a browser's main library is
// hundreds of megabytes.
const MaxProgram = 1 << 30

// Check gives an error unless path is an ordinary file (or a link to one).
// A file that does not exist gives the usual error, so os.IsNotExist works.
func Check(path string) error {
	info, err := Stat(path)
	if err != nil {
		return err
	}
	return mustBeRegular(path, info)
}

func mustBeRegular(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not an ordinary file", path)
	}
	return nil
}

// runningContainer splits the path of a file in a running container, whose
// whole file system Linux shows as /proc/<pid>/root. (?s) lets "." match a line
// break, which a file's name may hold: without it such a path would be taken for
// one of this machine's, and its links followed out of the container.
var runningContainer = regexp.MustCompile(`(?s)^(/proc/[0-9]+/root)/+(.+)$`)

// Open opens a file for reading, if it is an ordinary one.
func Open(path string) (*os.File, error) {
	// Looking first avoids opening a device at all.
	if err := Check(path); err != nil {
		return nil, err
	}
	if parts := runningContainer.FindStringSubmatch(path); parts != nil {
		return OpenWithin(parts[1], parts[2])
	}
	file, err := os.OpenFile(path, os.O_RDONLY|nonBlocking, 0)
	if err != nil {
		return nil, err
	}
	return checkOpened(file)
}

// OpenWithin opens an ordinary file inside the folder dir, and never one
// outside it, even if a link is put in the way while it is being opened. A
// link starting with "/" is refused, even one meant to stay inside: resolve
// links first (containers.View.Locate) where there may be some.
func OpenWithin(dir, name string) (*os.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.OpenFile(name, os.O_RDONLY|nonBlocking, 0)
	if err != nil {
		return nil, err
	}
	return checkOpened(file)
}

// checkOpened looks at what was really opened: the file may have been
// swapped since it was checked by name.
func checkOpened(file *os.File) (*os.File, error) {
	info, err := file.Stat()
	if err == nil {
		err = mustBeRegular(file.Name(), info)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// Read reads a whole file, if it is an ordinary one of at most MaxRead bytes.
func Read(path string) ([]byte, error) {
	return ReadLimit(path, MaxRead)
}

// ReadLimit is Read with another limit. A file over it is an error, not cut
// short, so that half a file is never taken for the whole.
func ReadLimit(path string, limit int64) ([]byte, error) {
	file, err := Open(path)
	if err != nil {
		return nil, err
	}
	return readAll(file, limit)
}

// ReadWithin is ReadLimit for a file opened by OpenWithin.
func ReadWithin(dir, name string, limit int64) ([]byte, error) {
	file, err := OpenWithin(dir, name)
	if err != nil {
		return nil, err
	}
	return readAll(file, limit)
}

// readAll reads and closes a file.
func readAll(file *os.File, limit int64) ([]byte, error) {
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is %w of %d bytes", file.Name(), ErrTooLarge, limit)
	}
	return data, nil
}
