package hostscan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// TestMergeNames checks that hard links to one file are listed once, with
// what was learnt under any of the names, while separate copies of a file
// stay apart.
func TestMergeNames(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "rescue")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(folder, "[")
	namesake := filepath.Join(folder, "rescue") // named as its folder
	third := filepath.Join(folder, "sh")
	separate := filepath.Join(folder, "copy") // the same bytes, another file
	for _, path := range []string{first, separate} {
		if err := os.WriteFile(path, []byte("program"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{namesake, third} {
		if err := os.Link(first, path); err != nil {
			t.Skip("no hard links here:", err)
		}
	}

	library := func(path, name string) softwarereport.Library {
		return softwarereport.Library{Name: name, Path: path, FoundBy: "disk search", LinkedBy: []string{}}
	}
	needed := library(third, "OpenSSL")
	needed.LinkedBy = []string{"/usr/bin/b", "/usr/bin/a"}
	report := &hostreport.Report{
		Libraries: []softwarereport.Library{
			library(first, "OpenSSL"), library(first, "BoringSSL"), library(namesake, "OpenSSL"),
			library(separate, "OpenSSL"), needed,
		},
		GoPrograms: []goreport.Program{{Path: first}, {Path: third}},
		ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{
			{Path: third, Programs: []string{"sh"}, Ports: []int{22}},
			{Path: separate, Programs: []string{"copy"}},
		}},
	}
	mergeNames(report, "/")

	got := []string{}
	for _, l := range report.Libraries {
		got = append(got, l.Name+" "+l.Path)
	}
	want := []string{"OpenSSL " + namesake, "BoringSSL " + first, "OpenSSL " + separate}
	if !slices.Equal(got, want) {
		t.Fatalf("libraries = %q, want %q", got, want)
	}
	kept := report.Libraries[0]
	if !slices.Equal(kept.OtherPaths, []string{first, third}) {
		t.Errorf("other names = %q", kept.OtherPaths)
	}
	if !slices.Equal(kept.LinkedBy, []string{"/usr/bin/a", "/usr/bin/b"}) {
		t.Errorf("linked by = %q", kept.LinkedBy)
	}
	if len(report.GoPrograms) != 1 || report.GoPrograms[0].Path != first || !slices.Equal(report.GoPrograms[0].OtherPaths, []string{third}) {
		t.Errorf("Go programs = %+v", report.GoPrograms)
	}
	// What "sh" was seen doing is shown for the name each list kept.
	use := map[string][]string{}
	for _, file := range report.ReadinessFacts.Files {
		use[file.Path] = file.Programs
	}
	for _, path := range []string{namesake, first} {
		if !slices.Equal(use[path], []string{"sh"}) {
			t.Errorf("use of %s = %q", path, use[path])
		}
	}
}
