//go:build linux || darwin || freebsd

package java

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestNamedPipesDoNotStopTheScan puts named pipes where a Java's version and
// settings are read from. Nothing ever writes to them, so opening one would
// wait for ever.
func TestNamedPipesDoNotStopTheScan(t *testing.T) {
	folder := t.TempDir()
	pipe := filepath.Join(folder, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip("cannot make a named pipe here:", err)
	}
	// Every file asked for turns out to be the pipe.
	toPipe := func(string) string { return pipe }

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, found := readIdentity(toPipe, folder); found {
			t.Error("a version was read from a named pipe")
		}
		s := &settings{values: map[string]string{}}
		if err := s.load(toPipe, "java.security", nil, 0); err == nil {
			t.Error("want an error for settings that are a named pipe")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reading a Java installation waited on a named pipe")
	}
}
