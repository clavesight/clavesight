package containers

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestIsAt(t *testing.T) {
	const docker = "/var/lib/docker/overlay2/abc/diff"
	for _, test := range []struct {
		program, path string
		want          bool
	}{
		{"/usr/bin/app", docker + "/usr/bin/app", true},
		{"/bin/app", docker + "/usr/bin/app", false}, // the end alone is not enough
		{"/usr/bin/app", "/usr/bin/app", false},      // the machine's own
		{"/app", "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/16/fs/app", true},
		{"/app", "/home/u/.local/share/containers/storage/overlay/abc/diff/app", true},
	} {
		if got := IsAt(test.program, test.path); got != test.want {
			t.Errorf("%s at %s: %v", test.program, test.path, got)
		}
	}
}

// A container's program is matched to the file it is. A stacked file has the
// layer's inode number and another device number, which a test cannot make without
// root: a hard link stands for a file that is the same, and the real thing was
// tried with Docker, Podman and k3s.
func TestMatcher(t *testing.T) {
	top := t.TempDir()
	root, layer := filepath.Join(top, "root"), filepath.Join(top, "overlay2", "abc", "diff")
	when := time.Now().Add(-time.Hour)
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(layer, "app"), "one")
	write(filepath.Join(layer, "copy"), "one")
	write(filepath.Join(root, "copy"), "one") // the same in all but its inode number
	write(filepath.Join(top, "srv", "tool"), "mounted")
	for from, to := range map[string]string{filepath.Join(layer, "app"): "app", filepath.Join(top, "srv", "tool"): "renamed"} {
		if err := os.Link(from, filepath.Join(root, to)); err != nil {
			t.Skip("no hard links here: ", err)
		}
	}
	matcher := &Matcher{}
	for _, test := range []struct {
		program, path string
		want          bool
	}{
		{"/app", filepath.Join(layer, "app"), true},
		{"/copy", filepath.Join(layer, "copy"), false},
		{"/renamed", filepath.Join(top, "srv", "tool"), true},
		{"/app", filepath.Join(top, "srv", "tool"), false},
		{"/missing", filepath.Join(layer, "missing"), false},
		{"/", root, false}, // a folder is no program
	} {
		for range 2 { // the second time from memory
			if got := matcher.Same(root, test.program, test.path); got != test.want {
				t.Errorf("%s and %s: %v", test.program, test.path, got)
			}
		}
	}
	if info, err := os.Lstat(root); err != nil || (inode(info) != 0) != (runtime.GOOS == "linux") {
		t.Errorf("inode number %d, %v", inode(info), err)
	}
}
