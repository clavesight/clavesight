package main

// A safety net for the direction of dependencies.
//
// The code that judges and draws reports must not depend on the code that
// reads machines and talks to servers, so that a change to a scanner cannot
// break it, and reading a saved results file needs no scanner. That is easy
// to undo by accident: one import of the list of subjects brings in every
// scanner.

import (
	"os/exec"
	"strings"
	"testing"
)

// corePackages are the folders under internal/ that must stay apart from the
// scanners (each with the folders inside it).
var corePackages = []string{"data", "judge", "render"}

func TestCoreDoesNotDependOnScanners(t *testing.T) {
	const internal = "github.com/clavesight/clavesight/internal/"
	patterns := []string{internal + "subject", internal + "subject/layout"}
	for _, folder := range corePackages {
		patterns = append(patterns, internal+folder+"/...")
	}
	for _, pattern := range patterns {
		out, err := exec.Command("go", "list", "-deps", pattern).Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pattern, err)
		}
		for _, dependency := range strings.Fields(string(out)) {
			path, ours := strings.CutPrefix(dependency, internal)
			// Of the subjects, the core may use only the interfaces and
			// the shared layout.
			subject := strings.HasPrefix(path, "subject/") && path != "subject/layout"
			if ours && (strings.HasPrefix(path, "scan/") || subject) {
				t.Errorf("%s depends on %s: hand it what it needs instead (see subject.Set)", pattern, path)
			}
		}
	}
}

// TestReadersDoNotDependOnSubjects: a subject uses readers, never the other
// way round, so that two subjects can share a reader and a change to one
// check cannot break it. (hostscan is not a reader: it runs the subjects. A
// collector is the half of one subject that reads: see the next test.)
func TestReadersDoNotDependOnSubjects(t *testing.T) {
	const internal = "github.com/clavesight/clavesight/internal/"
	out, err := exec.Command("go", "list", internal+"scan/host/...", internal+"scan/protocols/...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, reader := range strings.Fields(string(out)) {
		if reader == internal+"scan/host/hostscan" || strings.HasPrefix(reader, internal+"scan/host/collectors") {
			continue
		}
		deps, err := exec.Command("go", "list", "-deps", reader).Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", reader, err)
		}
		for _, dependency := range strings.Fields(string(deps)) {
			path, ours := strings.CutPrefix(dependency, internal)
			if ours && strings.HasPrefix(path, "subject/") {
				t.Errorf("%s depends on %s: move what it needs into a package of its own", reader, path)
			}
		}
	}
}

// TestCollectorsUseOnlyTheirOwnSubject: a collector may take a name or a rule
// from the subject it reads for, but a change to another check cannot break it.
func TestCollectorsUseOnlyTheirOwnSubject(t *testing.T) {
	const internal = "github.com/clavesight/clavesight/internal/"
	const folder = internal + "scan/host/collectors/"
	seen := 0
	for collector, imports := range importsOf(t, folder+"...") {
		name, isCollector := strings.CutPrefix(collector, folder)
		if !isCollector {
			continue // the table of the collectors, which names every subject
		}
		name, _, _ = strings.Cut(name, "/") // a package inside a collector's folder
		seen++
		for _, imported := range imports {
			if other, isSubject := strings.CutPrefix(imported, internal+"subject/"); isSubject && other != name && !strings.HasPrefix(other, name+"/") {
				t.Errorf("collector %s imports subject %s", name, other)
			}
		}
	}
	if seen < 4 {
		t.Errorf("found only %d collectors: is this test looking in the right folder?", seen)
	}
}

// TestNoSubjectScans: a subject judges and draws from the report only, so that a
// program that only judges saved results carries no scanner. What reads or connects
// goes in a package under internal/scan (see package collectors, and
// scanner/scans.go).
//
// It knows scanning code by its folder, and by package connect, which every connection
// is opened with (see TestScannersConnectThroughConnect). Package subject itself may
// name connect, for the ports that the host scan is to try (subject.ProbeTarget).
func TestNoSubjectScans(t *testing.T) {
	const internal = "github.com/clavesight/clavesight/internal/"
	seen := map[string]bool{}
	// Some files are only for one system, so each system is asked about.
	for _, system := range []string{"linux", "windows", "darwin", "freebsd"} {
		t.Setenv("GOOS", system)
		for path, imports := range importsOf(t, internal+"subject/...") {
			name := strings.TrimPrefix(path, internal+"subject/")
			seen[name] = true
			for _, imported := range imports {
				if strings.HasPrefix(imported, internal+"scan/") || imported == internal+"util/connect" && name != internal+"subject" {
					t.Errorf("subject %s uses scanning code (%s)", name, strings.TrimPrefix(imported, internal))
				}
			}
		}
	}
	if len(seen) < 20 {
		t.Errorf("found only %d subjects: is this test looking in the right folder?", len(seen))
	}
}

// importsOf gives what each package of a pattern imports itself, without its
// tests' imports.
func importsOf(t *testing.T, pattern string) map[string][]string {
	t.Helper()
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Imports " "}}`, pattern).Output()
	if err != nil {
		t.Fatalf("go list %s: %v", pattern, err)
	}
	found := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		found[fields[0]] = fields[1:]
	}
	return found
}

// TestScanningDoesNotJudge: a scan gathers facts, and package judge works out
// the answers afterwards, the same way for a new scan and a saved one. A
// scanner that knew the policy could come to record a different thing under a
// different one. (tlsanswer only reads facts: subjects use it to draw.)
func TestScanningDoesNotJudge(t *testing.T) {
	const internal = "github.com/clavesight/clavesight/internal/"
	out, err := exec.Command("go", "list", "-deps", internal+"scan/...").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dependency := range strings.Fields(string(out)) {
		switch path := strings.TrimPrefix(dependency, internal); path {
		case "judge", "judge/policy", "judge/readiness", "judge/estate":
			t.Errorf("scanning depends on %s: judge the report after the scan instead (package judge)", path)
		}
	}
}
