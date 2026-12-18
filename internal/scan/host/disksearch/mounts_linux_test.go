package disksearch

import "testing"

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
