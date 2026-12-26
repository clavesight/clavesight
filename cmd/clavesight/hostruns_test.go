package main

// What "clavesight host" prints and saves. Each run scans this machine for
// real, which takes seconds, so one run is asked several questions.

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/results"
)

func TestHostRun(t *testing.T) {
	empty, skipped := t.TempDir(), t.TempDir()
	t.Chdir(t.TempDir())
	old := watched
	watched = func() bool { return true }
	defer func() { watched = old }()

	o := runAll(t, "host", "--search-path", empty+", ", "--skip-path", skipped, "--include-caches", "--machine", "web01", "--site", "london")
	if o.code != 0 {
		t.Fatalf("exit code %d: %s", o.code, o.message)
	}
	wantAll(t, "the progress", o.message, "Scanning this machine.", "Searching the folders...", "Scan finished in ")
	wantAll(t, "the summary", o.out, "web01 (this machine)\n", "  PQ readiness:  ", "To read the full report:\n", " report --site london --name web01\n")
	records, _, err := results.Read(defaultSaveFile)
	if err != nil || len(records) != 1 {
		t.Fatalf("%d records, %v", len(records), err)
	}
	report := records[0].Host
	if records[0].Site != "london" || report.Machine.HostName != "web01" {
		t.Errorf("site %q, machine %q", records[0].Site, report.Machine.HostName)
	}
	if want := notAdministrator(runtime.GOOS); report.Machine.Administrator.IsNo() != strings.Contains(o.out, want) {
		t.Errorf("administrator %v, printed:\n%s", report.Machine.Administrator, o.out)
	}

	// On a screen, a page goes to a file named for the machine.
	watched = func() bool { return false }
	atScreen(t, true)
	o = runAll(t, "host", "--search-path", empty, "--machine", "web01", "--no-save", "--format", "html")
	page, err := os.ReadFile("web01.html")
	if err != nil || o.code != 0 || o.out != "" || !strings.Contains(string(page), "<!DOCTYPE html>") {
		t.Errorf("exit code %d, %v, printed %.200q", o.code, err, o.out)
	}
	wantNone(t, "a scan nobody watches", o.message, "Scanning this machine.")
}

func TestPathList(t *testing.T) {
	t.Chdir(t.TempDir())
	here, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pathList(" one , ,"+here), []string{filepath.Join(here, "one"), here}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := pathList(""); len(got) != 0 {
		t.Errorf("nothing given: %q", got)
	}
}

func TestDebugPrivilegeIsForWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("allowed here")
	}
	if o := runAll(t, "host", "--debug-privilege", "--no-save"); o.code != 2 || !strings.Contains(o.message, "for Windows only") {
		t.Errorf("exit code %d, %q", o.code, o.message)
	}
}
