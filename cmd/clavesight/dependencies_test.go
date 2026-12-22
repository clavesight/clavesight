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
// check cannot break it. (hostscan is not a reader: it runs the subjects.)
func TestReadersDoNotDependOnSubjects(t *testing.T) {
	const internal = "github.com/clavesight/clavesight/internal/"
	out, err := exec.Command("go", "list", internal+"scan/host/...", internal+"scan/protocols/...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, reader := range strings.Fields(string(out)) {
		if reader == internal+"scan/host/hostscan" {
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
