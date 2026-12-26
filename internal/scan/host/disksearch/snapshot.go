package disksearch

// This file decides which folders hold snapshots of a file system: the whole machine, or a
// part of it, as it was at some time. Nothing runs from them. openSUSE makes one before and
// after each change to its packages, and searching them would report every program several
// times, the old and unsafe versions that an update has replaced among them. On openSUSE the
// running system is itself one of the snapshots, and is searched where it is used, at "/".
//
// A snapshot is searched if it is what the user asked for (--search-path).

import (
	"path/filepath"
	"strings"
)

// snapshotReason says whether a folder holds snapshots, and if so the reason shown in the
// report's list of folders left out.
func snapshotReason(path string) (string, bool) {
	folder := filepath.ToSlash(path)
	switch {
	case strings.HasSuffix(folder, "/.snapshots"), // snapper (openSUSE, SLES, and others with btrfs)
		strings.HasSuffix(folder, "/.zfs"), // ZFS, where its snapshots are set to be visible
		strings.HasSuffix(folder, "/timeshift/snapshots"), strings.HasSuffix(folder, "/timeshift-btrfs/snapshots"):
		return "snapshots of how the disk was before", true
	}
	return "", false
}
