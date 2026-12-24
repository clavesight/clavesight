package libraries

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// The disk search reads the OpenSSL providers in an ossl-modules folder
// once, however many of its files it passes, so each is listed once.
func TestSearchReadsProviderFoldersOnce(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the sample provider is a Linux one")
	}
	root := t.TempDir()
	modules := filepath.Join(root, "opt/app/ossl-modules")
	if err := os.MkdirAll(modules, 0o755); err != nil {
		t.Fatal(err)
	}
	fips := "\x7fELF\x02\x01\x01\x00 \x00OpenSSL FIPS Provider\x003.5.4\x00 "
	for _, name := range []string{"fips.so", "other.so"} {
		if err := os.WriteFile(filepath.Join(modules, name), []byte(fips), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(modules)
	if err != nil {
		t.Fatal(err)
	}

	report := &hostreport.Report{}
	search := Collector{}.Search(report, root, nil)
	for _, entry := range entries {
		full := filepath.Join(modules, entry.Name())
		search.ByName(full, full, entry)
	}
	if len(report.Libraries) != 2 || report.Libraries[0].UpstreamVersion != "3.5.4" || len(report.Problems) != 0 {
		t.Errorf("libraries %+v, problems %v", report.Libraries, report.Problems)
	}
}
