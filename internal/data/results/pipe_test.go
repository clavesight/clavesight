//go:build unix

package results

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestCheckWritableDoesNotWaitOnAPipe: "--save /dev/stdout" in a pipeline, or a
// named pipe, is not opened to be checked. Opening one waits for a program at
// its other end, and closing it again tells that program all has been sent.
func TestCheckWritableDoesNotWaitOnAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("cannot make a named pipe here:", err)
	}
	done := make(chan error, 1)
	go func() { done <- CheckWritable(path) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waited on a named pipe")
	}
}
