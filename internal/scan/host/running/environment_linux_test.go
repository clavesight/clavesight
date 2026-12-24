//go:build linux

package running

import (
	"os"
	"path/filepath"
	"testing"
)

// A program's environment is read only when it has a setting to look for, a
// setting is shown only its own variables, and an environment that cannot be
// opened is told apart from one with no settings.
func TestEnvironmentIsReadOnlyWhenWanted(t *testing.T) {
	folder := t.TempDir()
	environment := filepath.Join(folder, "environ")
	if err := os.WriteFile(environment, []byte("MODE=a\x00TOOL_CONF=my.cnf\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(program string, files ...string) Process {
		process := Process{Program: "/usr/bin/tool", Files: files}
		describeStart(&process, program, func() []string { return nil }, linuxEnvironment(folder), false, "/srv/app", testSettings)
		return process
	}
	if p := read("/none/exe"); len(p.Settings) != 0 {
		t.Errorf("read the environment of a program with nothing to look for: %+v", p)
	}
	if p := read("/none/exe", "/usr/lib/libcrypto.so.3"); p.Settings["conf"] != "/srv/app/my.cnf" || len(p.Settings) != 1 {
		t.Errorf("a program using OpenSSL: %+v", p)
	}
	if p := read("/usr/bin/tool"); p.Settings["MODE"] != "a" || len(p.Settings) != 1 {
		t.Errorf("a program with the other setting: %+v", p)
	}
	if err := os.Remove(environment); err != nil {
		t.Fatal(err)
	}
	if p := read("/usr/bin/tool"); !p.EnvironmentUnread {
		t.Errorf("an environment that cannot be opened: %+v", p)
	}
	if p := read("/none/exe"); p.EnvironmentUnread {
		t.Errorf("nothing was to be read: %+v", p)
	}
}
