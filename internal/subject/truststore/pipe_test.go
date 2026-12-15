//go:build linux || darwin || freebsd

package truststore

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestNamedPipesDoNotStopTheScan puts named pipes, and a link to one, where
// trust stores are read from. Nothing ever writes to them, so opening one
// would wait for ever.
func TestNamedPipesDoNotStopTheScan(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"certs/pipe.pem", "certs/0a1b2c3d.0", "bundle.pem", "java/lib/security/cacerts", debianConfig} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Skip("cannot make a named pipe here:", err)
		}
	}
	if err := os.Symlink("pipe.pem", filepath.Join(root, "certs", "link.pem")); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		result := &Result{}
		result.readFile(root, "/bundle.pem")
		result.readHashedFolder(root, "/certs")
		result.readFolder(root, folder{path: "/certs"})
		result.AddJavaStore(root, "/java", nil)
		countDebianRefused(root)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reading a trust store waited on a named pipe")
	}
}
