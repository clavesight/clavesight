//go:build !windows

package serviceconf

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A folder as Kubernetes mounts a ConfigMap (k3s 1.37): each file is met through
// its link and in the dated folder, and is given once, by its own name. One in a
// folder of the ConfigMap is not met through its link, but is not lost.
func TestProxyFolderConfigMap(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	const kept = "/config/..2026_12_24_09_23_50.4214870927"
	write(t, root, kept+"/tls.yml", "a: 1\n")
	write(t, root, kept+"/sub/more.yml", "a: 2\n")
	write(t, root, "/config/plain.yml", "a: 1\n") // the same text, but another file
	for name, target := range map[string]string{"..data": filepath.Base(kept), "tls.yml": "..data/tls.yml", "sub": "..data/sub"} {
		if err := os.Symlink(target, filepath.Join(root, "config", name)); err != nil {
			t.Fatal(err)
		}
	}
	got := []string{}
	for _, text := range proxyFolder(root, "/config") {
		got = append(got, text.path)
	}
	if want := []string{"/config/plain.yml", "/config/tls.yml", kept + "/sub/more.yml"}; !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
