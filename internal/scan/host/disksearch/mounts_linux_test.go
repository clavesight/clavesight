package disksearch

import (
	"maps"
	"testing"
)

func TestParseMountInfo(t *testing.T) {
	text := `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
36 25 0:32 / /proc rw,nosuid shared:13 - proc proc rw
40 22 0:40 / /mnt/my\040share rw - nfs4 server:/export rw
41 22 0:41 / /run rw - tmpfs tmpfs rw
50 22 0:50 / /var/lib/docker/overlay2/abc/merged rw - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/X
`
	mounts := parseMountInfo(text)
	if mounts["/"] != "ext4" || mounts["/proc"] != "proc" || mounts["/mnt/my share"] != "nfs4" || mounts["/run"] != "tmpfs" ||
		mounts["/var/lib/docker/overlay2/abc/merged"] != "overlay" {
		t.Errorf("%v", mounts)
	}
}

func TestParseMountInfoEscapes(t *testing.T) {
	mounts := parseMountInfo(`9 1 0:1 / /a\011b\012c\134040 rw - ext4 /dev/x rw`)
	if mounts["/a\tb\nc\\040"] != "ext4" {
		t.Errorf("%q", mounts)
	}
}

func FuzzParseMountInfo(f *testing.F) {
	f.Add(`36 25 0:32 / /proc rw,nosuid shared:13 - proc proc rw`)
	f.Fuzz(func(t *testing.T, text string) { parseMountInfo(text) })
}

// TestSkipFolders: folders whose files are not this machine's own are left out,
// with the reason, and lines of the mount table that make no sense are passed
// over.
func TestSkipFolders(t *testing.T) {
	skips := map[string]string{}
	skipMounts(skips, `22 1 8:1 / / rw - ext4 /dev/sda1 rw
40 22 0:40 / /mnt/share rw - nfs4 server:/export rw
41 22 0:41 / /run rw - tmpfs tmpfs rw
no separator here at all nfs4
1 2 3 - nfs4
42 22 0:42 / /mnt/nothing rw - `)
	want := map[string]string{"/mnt/share": "network file system, nfs4", "/run": "in memory, tmpfs"}
	if !maps.Equal(skips, want) {
		t.Errorf("left out %v, want %v", skips, want)
	}

	// This machine's own mount table is read for its real root only.
	if skips := skipFolders("/samples"); !maps.Equal(skips, alwaysSkipped) {
		t.Errorf("for a folder of samples: %v", skips)
	}
	for _, root := range []string{"", "/"} {
		own := skipFolders(root)
		for folder, reason := range alwaysSkipped {
			if own[folder] == "" {
				t.Errorf("root %q: %s (%s) is not left out", root, folder, reason)
			}
		}
		// Any Linux machine has something mounted below /proc, /sys or /dev.
		if len(own) <= len(alwaysSkipped) {
			t.Errorf("root %q: the mount table added nothing: %v", root, own)
		}
	}
}
