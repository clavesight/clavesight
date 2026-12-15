//go:build linux || darwin || freebsd

package containers

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestNamedPipesDoNotStopTheScan checks that a named pipe where container
// storage keeps a file is passed over. A rootless Podman user can write to
// their own storage, which a scan run as root reads.
func TestNamedPipesDoNotStopTheScan(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip("cannot make a named pipe here:", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		var into any
		if readJSON(pipe, &into) || readText(pipe) != "" {
			t.Error("something was read from a named pipe")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reading container storage waited on a named pipe")
	}
}
