//go:build freebsd || darwin

package disksearch

import (
	"golang.org/x/sys/unix"
)

// defaultStarts is where the walk starts when no folders are given.
func defaultStarts() []string { return []string{"/"} }

// alwaysSkipped are left out whatever the system says of its mounts.
var alwaysSkipped = map[string]string{
	"/dev":            "not real files",
	"/proc":           "not real files",
	"/System/Volumes": "the same files again (macOS)",
	"/Volumes":        "other disks and network shares (macOS)",
	"/net":            "network file systems",
	"/afs":            "network file system",
}

// skippedTypes are the types of local file system left out, with the reason. Those of other
// machines need no list, as the system marks them (see mountReason).
var skippedTypes = map[string]string{
	"devfs": "not real files", "procfs": "not real files", "fdescfs": "not real files", "mqueuefs": "not real files",
	"linprocfs": "not real files", "linsysfs": "not real files",
	"autofs": "mounted on demand",
	"tmpfs":  "in memory",
	// Another view of a folder that is searched where it is. Jails share a system this way.
	"nullfs": "the same files as another folder",
	"p9fs":   "virtual machine share",
}

// skipFolders lists the folders to leave out. The mounts are those of this machine, and are
// asked for only when that is what is searched (root "/").
func skipFolders(root string) map[string]string {
	skips := map[string]string{}
	for folder, reason := range alwaysSkipped {
		skips[folder] = reason
	}
	if root != "" && root != "/" {
		return skips
	}
	for _, mount := range mounts() {
		fsType := unix.ByteSliceToString(mount.Fstypename[:])
		if reason := mountReason(fsType, mount.Flags&unix.MNT_LOCAL != 0); reason != "" {
			skips[unix.ByteSliceToString(mount.Mntonname[:])] = reason
		}
	}
	return skips
}

// mounts gives what is mounted. MNT_NOWAIT answers from what the system remembers: without it,
// a file server that is switched off would hold up the scan.
func mounts() []unix.Statfs_t {
	count, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil
	}
	// A few more, as something may be mounted between the two questions.
	found := make([]unix.Statfs_t, count+8)
	count, err = unix.Getfsstat(found, unix.MNT_NOWAIT)
	if err != nil {
		return nil
	}
	return found[:min(count, len(found))]
}

// mountReason says why a file system is left out, "" if it is searched. local is whether the
// system says that its files are on this machine.
func mountReason(fsType string, local bool) string {
	if reason, skip := skippedTypes[fsType]; skip {
		return reason + ", " + fsType
	}
	if !local {
		return "network file system, " + fsType
	}
	return ""
}
