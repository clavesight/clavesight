package libfiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// The texts are those of Alpine's, Debian's and Ubuntu's programs.
func TestDropbear(t *testing.T) {
	t.Parallel()
	const old, pq = "\x7fELF SSH-2.0-dropbear_2022.83\x00curve25519-sha256\x00", "\x7fELF SSH-2.0-dropbear_2026.95\x00mlkem768x25519-sha256\x00sntrup761x25519-sha512\x00"
	for _, test := range []struct {
		file, contents, name, version, description string
		found                                      int
	}{
		{"dropbear", old, catalogue.Dropbear, "2022.83", softwarereport.InsideSSHServer, 0},
		{"dropbear", pq, catalogue.Dropbear, "2026.95", softwarereport.InsideSSHServer, 2},
		{"dropbearmulti", pq, catalogue.Dropbear, "2026.95", softwarereport.InsideSSHServer, 2},
		{"dbclient", pq, catalogue.DropbearClient, "2026.95", softwarereport.InsideSSHClient, 2},
		{"dropbear", "#!/bin/sh\n# starts dropbear\n", "", "", "", 0},
	} {
		path := filepath.Join(t.TempDir(), test.file)
		if err := os.WriteFile(path, []byte(test.contents), 0o755); err != nil {
			t.Fatal(err)
		}
		found, ok, err := IdentifySSHClient(path)
		if !MayBeSSHClient(path) || err != nil || ok != (test.name != "") || found.Name != test.name || found.Version != test.version ||
			found.Description != test.description || len(found.FoundInFile) != test.found {
			t.Errorf("%s: %v %v %+v", test.file, ok, err, found)
		}
	}
}
