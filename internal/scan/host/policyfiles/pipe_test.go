//go:build linux || darwin || freebsd

package policyfiles

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
)

// TestNamedPipeDoesNotStopTheScan puts a named pipe where the policy's state
// is read from. Nothing ever writes to it, so opening it would wait for ever.
func TestNamedPipeDoesNotStopTheScan(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, cryptopolicyreport.StateFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("cannot make a named pipe here:", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Read(root)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reading the crypto policy waited on a named pipe")
	}
}
