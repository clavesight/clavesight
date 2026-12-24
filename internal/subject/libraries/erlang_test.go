package libraries

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// TestErlang: the answer of Erlang's TLS goes by its version and by what its
// crypto was built with, and its SSH is listed without one.
func TestErlang(t *testing.T) {
	looked, has := []string{catalogue.MLKEM}, []string{catalogue.MLKEM}
	for name, c := range map[string]struct {
		library, version string
		looked, found    []string
		primitive        string
		answer, says     string // "" for one that is not counted
	}{
		"Erlang 29":                 {catalogue.ErlangTLS, "11.7", looked, has, "Erlang-TLS-with-ML-KEM", hostreport.ReadyYes, "first by default"},
		"Erlang 28.3":               {catalogue.ErlangTLS, "11.5.1", looked, has, "Erlang-TLS-ML-KEM-after-classical", hostreport.ReadyUnknown, "classical groups first"},
		"Erlang 28.1":               {catalogue.ErlangTLS, "11.4", looked, has, "Erlang-TLS-without-ML-KEM", hostreport.ReadyNo, "before Erlang 28.3 (its ssl 11.5)"},
		"Erlang 27":                 {catalogue.ErlangTLS, "11.2.12.16", nil, nil, "Erlang-TLS-without-ML-KEM", hostreport.ReadyNo, "before Erlang 28.3"},
		"Erlang 29, an old OpenSSL": {catalogue.ErlangTLS, "11.8.1", looked, nil, "Erlang-TLS-without-ML-KEM", hostreport.ReadyNo, "OpenSSL older than 3.5"},
		"Erlang 29, not told":       {catalogue.ErlangTLS, "11.8.1", nil, nil, "", hostreport.ReadyUnknown, "could not be told"},
		"SSH":                       {catalogue.ErlangSSH, "5.4", looked, nil, "", "", ""},
	} {
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: c.library, UpstreamVersion: c.version,
			Path: "/usr/lib/erlang/lib/ssl-1/ebin/ssl.app", FoundBy: "disk search",
			LibraryEvidence: softwarereport.LibraryEvidence{LookedFor: c.looked, FoundInFile: c.found}}}}
		Finder{}.AnswerEntries(report)
		if got := strings.Join(report.Libraries[0].Primitives, " "); got != c.primitive {
			t.Errorf("%s: primitive %q, want %q", name, got, c.primitive)
		}
		parts := Finder{}.Stacks(report)
		if c.answer == "" {
			if len(parts) != 0 {
				t.Errorf("%s: counted: %+v", name, parts)
			}
			continue
		}
		if len(parts) != 1 || parts[0].PostQuantum != c.answer || !strings.Contains(parts[0].Why, c.says) {
			t.Errorf("%s: %+v", name, parts)
			continue
		}
		// The use of anything in its folder is its use, and the scan must
		// watch the very folder that the part names.
		if folders := (Finder{}).Folders(report); !parts[0].Folder || len(folders) != 1 || folders[0] != parts[0].File || folders[0] != "/usr/lib/erlang" {
			t.Errorf("%s: watches %q, folders %q", name, parts[0].File, folders)
		}
	}
	if packageVersionIsLibrarys(catalogue.ErlangTLS, "erlang") {
		t.Error("the version of Erlang is not that of its ssl")
	}
}
