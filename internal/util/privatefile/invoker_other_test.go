//go:build !windows

package privatefile

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
)

func TestInvoker(t *testing.T) {
	t.Setenv("DOAS_USER", "")
	for _, c := range []struct {
		uid, gid string
		ok       bool
	}{
		{"", "", false},
		{"1234", "5678", true},
		{"1234", "", false},
		{"not a number", "5678", false},
	} {
		t.Setenv("SUDO_UID", c.uid)
		t.Setenv("SUDO_GID", c.gid)
		uid, gid, command, ok := invoker()
		if ok != c.ok || ok && (uid != 1234 || gid != 5678 || command != "sudo") {
			t.Errorf("SUDO_UID=%q SUDO_GID=%q: %d, %d, %q, %v", c.uid, c.gid, uid, gid, command, ok)
		}
	}
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	t.Setenv("SUDO_UID", "")
	t.Setenv("DOAS_USER", me.Username)
	if uid, _, command, ok := invoker(); !ok || uid != os.Getuid() || command != "doas" {
		t.Errorf("doas: %d, %q, %v", uid, command, ok)
	}
}

func TestElevationFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOAS_USER", "")
	t.Setenv("SUDO_GID", "1")
	for _, c := range []struct{ uid, want string }{
		{"", ""},                                // not run through sudo
		{strconv.Itoa(os.Getuid()), ""},         // their own file
		{strconv.Itoa(os.Getuid() + 1), "sudo"}, // somebody else's
	} {
		t.Setenv("SUDO_UID", c.uid)
		if got := elevationFor(info); got != c.want {
			t.Errorf("SUDO_UID=%q: %q, want %q", c.uid, got, c.want)
		}
	}
}
