//go:build linux

package running

import (
	"os"
	"path/filepath"
	"testing"
)

// A program's environment is read only when it has a setting to look for,
// and one that cannot be opened is told apart from one with no settings.
func TestEnvironmentIsReadOnlyWhenWanted(t *testing.T) {
	folder := t.TempDir()
	environment := filepath.Join(folder, "environ")
	contents := []byte("GODEBUG=tlsmlkem=1\x00OPENSSL_CONF=my.cnf\x00")
	if err := os.WriteFile(environment, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(folder, "exe")
	if err := os.WriteFile(other, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(program string, files ...string) Process {
		process := Process{Program: "/usr/bin/tool", Files: files}
		describeRuntime(&process, program, nil, linuxEnvironment(folder), false, "/srv/app")
		return process
	}
	if p := read(other); p.GODEBUG != "" || p.OpenSSLConf != "" {
		t.Errorf("read the environment of a program with nothing to look for: %+v", p)
	}
	if p := read(other, "/usr/lib/libcrypto.so.3"); p.OpenSSLConf != "/srv/app/my.cnf" || p.GODEBUG != "" {
		t.Errorf("a program using OpenSSL: %+v", p)
	}
	// The test program is itself a Go program.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if p := read(self); p.GODEBUG != "tlsmlkem=1" || p.OpenSSLConf != "" {
		t.Errorf("a Go program: %+v", p)
	}
	if err := os.Remove(environment); err != nil {
		t.Fatal(err)
	}
	if p := read(self); !p.EnvironmentUnread {
		t.Errorf("an environment that cannot be opened: %+v", p)
	}
}
