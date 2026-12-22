package java

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
)

func TestRunningSettings(t *testing.T) {
	folder := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := write("java.security", "jdk.tls.disabledAlgorithms=SSLv3, TLSv1\n")
	refusing := write("refusing", "jdk.tls.disabledAlgorithms=X25519MLKEM768\n")
	installation := func() javareport.Installation {
		return javareport.Installation{Path: folder, SettingsFiles: []string{base}, Version: "27.0.1",
			TLSDisabledAlgorithms: []string{"SSLv3", "TLSv1"}}
	}
	cases := []struct {
		name string
		run  RunSettings
		off  bool
		tls1 string
	}{
		{"groups without ML-KEM", RunSettings{Program: "app", NamedGroups: "x25519,secp256r1"}, true, Disabled},
		{"groups with it", RunSettings{Program: "app", NamedGroups: "X25519MLKEM768,x25519"}, false, Disabled},
		{"a file refusing it", RunSettings{Program: "app", SecurityFile: refusing}, true, Allowed},
		{"a replacing file", RunSettings{Program: "app", SecurityFile: write("empty", ""), SecurityReplaces: true}, false, Allowed},
		{"an added empty file", RunSettings{Program: "app", SecurityFile: write("empty2", "")}, false, Disabled},
	}
	for _, c := range cases {
		j := installation()
		MarkRunning(&j, []RunSettings{c.run, c.run}, false)
		if len(j.Running) != 1 {
			t.Errorf("%s: %d runs recorded, not one", c.name, len(j.Running))
		}
		answer(&j)
		if off := !slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM); off != c.off {
			t.Errorf("%s: off %v (%v)", c.name, off, j.RunningSettings)
		}
		// A file that replaces or changes the list can allow TLS 1.0 again.
		if got := statuses(j.Checks)["TLS 1.0"]; got != c.tls1 {
			t.Errorf("%s: TLS 1.0 %s, want %s", c.name, got, c.tls1)
		}
	}
}
