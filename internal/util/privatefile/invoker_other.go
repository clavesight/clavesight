//go:build !windows

package privatefile

import (
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// invoker is the person who ran the program through sudo or doas, and the
// command they used. ok is false if neither was used, or who it was cannot be
// told.
func invoker() (uid, gid int, command string, ok bool) {
	if id := os.Getenv("SUDO_UID"); id != "" {
		uid, uidErr := strconv.Atoi(id)
		gid, gidErr := strconv.Atoi(os.Getenv("SUDO_GID"))
		return uid, gid, "sudo", uidErr == nil && gidErr == nil
	}
	name := os.Getenv("DOAS_USER") // doas gives the name only
	if name == "" {
		return 0, 0, "", false
	}
	account, err := user.Lookup(name)
	if err != nil {
		return 0, 0, "", false
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	return uid, gid, "doas", uidErr == nil && gidErr == nil
}

// giveToInvoker hands a file that root has just made to the person who ran
// sudo or doas, who could not otherwise open it. It is left to root if that
// cannot be done. The open file is changed, not its name, so a name swapped
// in the meantime gains nothing.
func giveToInvoker(file *os.File) {
	if os.Geteuid() != 0 {
		return
	}
	if uid, gid, _, ok := invoker(); ok {
		_ = file.Chown(uid, gid)
	}
}

// ElevationFor is "sudo" or "doas" if the program is running through it and
// the person who ran it does not own the file at path, so that they need it
// again to read the file. Otherwise it is "".
func ElevationFor(path string) string {
	if os.Geteuid() != 0 {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return elevationFor(info)
}

// elevationFor is ElevationFor, apart from the check that this is root, so
// that it can be tested by anyone.
func elevationFor(info fs.FileInfo) string {
	uid, _, command, ok := invoker()
	stat, known := info.Sys().(*syscall.Stat_t)
	if !ok || !known || int(stat.Uid) == uid {
		return ""
	}
	return command
}
