//go:build linux

package running

import (
	"os"
	"path/filepath"
	"testing"
)

// Only the environment of a Go program is opened: a folder with a program
// that is not Go, and an environment holding a setting, gives nothing.
func TestOnlyGoProgramsAreRead(t *testing.T) {
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "environ"), []byte("GODEBUG=tlsmlkem=1\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "exe"), []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, unread := readGODEBUG(folder); got != "" || unread {
		t.Errorf("read the environment of a program that is not Go: %q", got)
	}
	// The test program is itself a Go program.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(folder, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, filepath.Join(folder, "exe")); err != nil {
		t.Fatal(err)
	}
	if got, unread := readGODEBUG(folder); got != "tlsmlkem=1" || unread {
		t.Errorf("a Go program's environment: %q", got)
	}
	// A Go program whose environment cannot be opened is told apart from one
	// with no setting.
	if err := os.Remove(filepath.Join(folder, "environ")); err != nil {
		t.Fatal(err)
	}
	if got, unread := readGODEBUG(folder); got != "" || !unread {
		t.Errorf("an environment that cannot be opened: %q, unread %v", got, unread)
	}
}
