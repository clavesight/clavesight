//go:build !windows

package results

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// These test what a run as root does, by calling openGuarded with the test's
// own user in root's place.

func TestGuardedOpenAddsToItsOwnFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	owners := []uint32{uint32(os.Getuid())}
	for _, line := range []string{"one\n", "two\n"} {
		file, err := openGuarded(path, owners)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString(line); err != nil {
			t.Fatal(err)
		}
		file.Close()
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "one\ntwo\n" {
		t.Errorf("file holds %q, error %v", data, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("new file: %v, %v", info.Mode(), err)
	}
}

func TestGuardedOpenRefuses(t *testing.T) {
	folder := t.TempDir()
	owners := []uint32{uint32(os.Getuid())}
	at := func(name string) string { return filepath.Join(folder, name) }
	for _, name := range []string{"target", "twice", "theirs"} {
		if err := os.WriteFile(at(name), []byte("kept\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(os.Symlink(at("target"), at("link")), os.Symlink(at("made"), at("dangling")),
		os.Link(at("twice"), at("second")), syscall.Mkfifo(at("pipe"), 0o600)); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name   string
		owners []uint32
		want   error // nil: any error
	}{
		{"link", owners, errLink},
		{"dangling", owners, errLink},
		{"second", owners, errSecondName},
		{"theirs", []uint32{uint32(os.Getuid()) + 1}, errOwner},
		{"pipe", owners, nil}, // nobody is reading: an error, not a wait
	} {
		file, err := openGuarded(at(c.name), c.owners)
		if err == nil {
			file.Close()
			t.Errorf("%s: opened", c.name)
		} else if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := os.Lstat(at("made")); err == nil {
		t.Error("the target of a link was created")
	}
}

func TestTrustedOwners(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	t.Setenv("DOAS_USER", "")
	if got := trustedOwners(); !slices.Equal(got, []uint32{0}) {
		t.Errorf("root alone: %v", got)
	}
	t.Setenv("SUDO_UID", "1234")
	if got := trustedOwners(); !slices.Equal(got, []uint32{0, 1234}) {
		t.Errorf("sudo: %v", got)
	}
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	t.Setenv("SUDO_UID", "not a number")
	t.Setenv("DOAS_USER", me.Username)
	if got := trustedOwners(); !slices.Equal(got, []uint32{0, uint32(os.Getuid())}) {
		t.Errorf("doas: %v", got)
	}
}
