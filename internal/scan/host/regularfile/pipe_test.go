//go:build unix

package regularfile

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestPipeDoesNotWait: a pipe swapped in after the check must not stop the
// scan, so even opening one directly returns at once, with an error.
func TestPipeDoesNotWait(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skip("cannot make a named pipe here:", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := ReadWithin(dir, "pipe", 100); err == nil {
			t.Error("a pipe was read")
		}
		if _, err := Read(filepath.Join(dir, "pipe")); err == nil {
			t.Error("a pipe was read")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("waited on a named pipe")
	}
}
