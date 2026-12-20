//go:build !windows

package results

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"slices"
	"strconv"
	"syscall"

	"github.com/clavesight/clavesight/internal/util/privatefile"
)

// openForAppend opens the results file for adding to, creating it if it is
// missing. A new file is readable only by its owner (0600): it lists every
// server scanned, its weaknesses and the software on each machine, which is
// what an attacker would look for. To let others read it, change the file's
// permissions afterwards; they are then left alone.
//
// Run as root, it refuses a file that may be another user's trap (see
// open.go).
func openForAppend(path string) (*os.File, error) {
	if os.Geteuid() != 0 {
		return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	}
	return openGuarded(path, trustedOwners())
}

// trustedOwners are the users whose results file root adds to: root, and the
// user who ran sudo or doas, whose own file it then is.
func trustedOwners() []uint32 {
	owners := []uint32{0}
	ids := []string{os.Getenv("SUDO_UID")}
	if name := os.Getenv("DOAS_USER"); name != "" { // doas gives the name only
		if account, err := user.Lookup(name); err == nil {
			ids = append(ids, account.Uid)
		}
	}
	for _, id := range ids {
		if number, err := strconv.ParseUint(id, 10, 32); err == nil {
			owners = append(owners, uint32(number))
		}
	}
	return owners
}

// openGuarded is openForAppend for root. A new file goes to the user who ran
// sudo or doas (package privatefile). For one that is there already, the name
// must not be a link, and the file must belong to one of owners and have no other name. What is checked
// is the file that was opened, so it cannot be changed in between.
func openGuarded(path string, owners []uint32) (*os.File, error) {
	if file, err := privatefile.Create(path); !errors.Is(err, fs.ErrExist) {
		return file, err
	}
	// O_NONBLOCK so that a named pipe with nobody reading it is an error,
	// not a wait for ever. It changes nothing for an ordinary file.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		// The error for a link differs between systems, so look.
		if info, lstatErr := os.Lstat(path); lstatErr == nil && info.Mode()&fs.ModeSymlink != 0 {
			return nil, errLink
		}
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	stat, known := info.Sys().(*syscall.Stat_t)
	switch {
	case !known || !slices.Contains(owners, stat.Uid):
		err = errOwner
	case info.Mode().IsRegular() && stat.Nlink > 1:
		err = errSecondName
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
