//go:build freebsd || darwin

package disksearch

import (
	"maps"
	"testing"
)

func TestMountReason(t *testing.T) {
	for _, c := range []struct {
		fsType string
		local  bool
		want   string
	}{
		{"ufs", true, ""}, {"zfs", true, ""}, {"apfs", true, ""},
		{"nfs", false, "network file system, nfs"}, {"smbfs", false, "network file system, smbfs"},
		{"tmpfs", true, "in memory, tmpfs"}, {"nullfs", true, "the same files as another folder, nullfs"},
		// The type tells more than that its files are elsewhere.
		{"autofs", false, "mounted on demand, autofs"},
	} {
		if got := mountReason(c.fsType, c.local); got != c.want {
			t.Errorf("%s: %q, want %q", c.fsType, got, c.want)
		}
	}
}

// This machine's own mounts are read for its real root only.
func TestSkipFoldersFromMounts(t *testing.T) {
	if skips := skipFolders("/samples"); !maps.Equal(skips, alwaysSkipped) {
		t.Errorf("for a folder of samples: %v", skips)
	}
	own := skipFolders("/")
	for folder := range alwaysSkipped {
		if own[folder] == "" {
			t.Errorf("%s is not left out", folder)
		}
	}
	if own["/"] != "" {
		t.Errorf("the system's own disk is left out: %s", own["/"])
	}
	// /dev is mounted on every FreeBSD and macOS.
	if own["/dev"] != "not real files, devfs" {
		t.Errorf("the mounts were not read: %v", own)
	}
}
