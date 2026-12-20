//go:build !windows

package privatefile

import "os"

// Create makes a new file at path, open for adding to, that only its owner can
// read (0600). It fails if anything is there already, a link included, with an
// error that errors.Is reports as fs.ErrExist. Under sudo or doas the file
// belongs to the person who ran it.
func Create(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		giveToInvoker(file)
	}
	return file, err
}
