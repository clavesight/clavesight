//go:build linux

package running

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGODEBUGOfAnEnvironment(t *testing.T) {
	for name, test := range map[string]struct{ environment, want string }{
		"alone":         {"GODEBUG=tlsmlkem=1\x00", "tlsmlkem=1"},
		"among others":  {"PATH=/usr/bin\x00DB_PASSWORD=hunter2\x00GODEBUG=tlsmlkem=0,tls10server=1\x00HOME=/root\x00", "tlsmlkem=0,tls10server=1"},
		"no final zero": {"A=b\x00GODEBUG=x509sha1=1", "x509sha1=1"},
		"none":          {"PATH=/usr/bin\x00HOME=/root\x00", ""},
		"empty":         {"", ""},
		"the first":     {"GODEBUG=tlsmlkem=1\x00GODEBUG=tlsmlkem=0\x00", "tlsmlkem=1"},
		"not a prefix":  {"MYGODEBUG=tlsmlkem=1\x00", ""},
		// Whatever else is written there is not kept: nothing but settings
		// can reach a report.
		"junk dropped": {"GODEBUG=tlsmlkem=1,token=abc def,<b>x</b>,=,a=b c,x509sha1=1\x00", "tlsmlkem=1,x509sha1=1"},
		"secret":       {"GODEBUG=hunter2\x00", ""},
	} {
		if got := godebugOf(strings.NewReader(test.environment)); got != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

// A very long entry, or a long GODEBUG, is not taken or is cut.
func TestGODEBUGLimits(t *testing.T) {
	long := "A=" + strings.Repeat("x", maxEntry+10) + "\x00GODEBUG=tlsmlkem=1\x00"
	if got := godebugOf(strings.NewReader(long)); got != "" {
		t.Errorf("after an entry too long to read: %q", got)
	}
	many := "GODEBUG=" + strings.Repeat("a=1,", 500) + "\x00"
	if got := godebugOf(strings.NewReader(many)); len(got) > maxGODEBUG {
		t.Errorf("a long setting is %d bytes", len(got))
	}
}

func FuzzGODEBUGOfAnEnvironment(f *testing.F) {
	f.Add("A=b\x00GODEBUG=tlsmlkem=1\x00")
	f.Add("GODEBUG=\x00\x00=,")
	f.Fuzz(func(t *testing.T, environment string) {
		got := godebugOf(strings.NewReader(environment))
		if len(got) > maxGODEBUG {
			t.Errorf("%d bytes kept", len(got))
		}
		for _, item := range strings.Split(got, ",") {
			if got != "" && !godebugSetting.MatchString(item) {
				t.Errorf("kept %q", item)
			}
		}
	})
}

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
