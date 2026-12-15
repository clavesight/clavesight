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
