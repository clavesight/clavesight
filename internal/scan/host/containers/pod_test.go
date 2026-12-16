//go:build linux

package containers

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestPodNameStaysInTheContainer checks that the files a pod is named from
// cannot stop the scan or bring one of this machine's files into the report.
func TestPodNameStaysInTheContainer(t *testing.T) {
	// outside stands for a file of this machine, not of the container.
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// container makes a container's file system whose hostname is made by
	// the given function.
	container := func(hostname func(path string) error) string {
		root := t.TempDir()
		etc := filepath.Join(root, "etc")
		if err := os.Mkdir(etc, 0o755); err != nil {
			t.Fatal(err)
		}
		resolv := []byte("search shop.svc.cluster.local svc.cluster.local\n")
		if err := os.WriteFile(filepath.Join(etc, "resolv.conf"), resolv, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := hostname(filepath.Join(etc, "hostname")); err != nil {
			t.Fatal(err)
		}
		return root
	}

	tests := []struct {
		name     string
		hostname func(path string) error
		want     string
	}{
		{"ordinary file", func(path string) error { return os.WriteFile(path, []byte("web-1\n"), 0o644) }, "shop/web-1"},
		{"absolute link out", func(path string) error { return os.Symlink(outside, path) }, ""},
		{"relative link out", func(path string) error {
			relative, err := filepath.Rel(filepath.Dir(path), outside)
			if err != nil {
				return err
			}
			return os.Symlink(relative, path)
		}, ""},
		{"named pipe", func(path string) error { return syscall.Mkfifo(path, 0o600) }, ""},
	}
	for _, test := range tests {
		root := container(test.hostname)
		got := make(chan string, 1)
		go func() { got <- kubernetesPod(root) }()
		select {
		case name := <-got:
			if name != test.want {
				t.Errorf("%s: got %q, want %q", test.name, name, test.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the scan waited for ever", test.name)
		}
	}
}
