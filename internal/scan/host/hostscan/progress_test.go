package hostscan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// heard records what a scan reports of its progress.
type heard struct {
	stages []string
	files  int
}

func (h *heard) Stage(name string) { h.stages = append(h.stages, name) }
func (h *heard) File()             { h.files++ }

// A scan names its parts in order, and counts the files of the disk search as
// the report does.
func TestScanReportsProgress(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two", "three"} {
		if err := os.WriteFile(filepath.Join(root, "opt", name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	progress := &heard{}
	report := Scan(Options{root: root, SearchPaths: []string{string(filepath.Separator) + "opt"}, Progress: progress})

	want := []string{"Reading libraries and settings", "Searching the folders", "Asking the package manager",
		"Reading more settings", "Checking running programs", "Putting the report together"}
	if !slices.Equal(progress.stages, want) {
		t.Errorf("stages %q, want %q", progress.stages, want)
	}
	if progress.files != 3 || report.DiskSearch.Files != 3 {
		t.Errorf("counted %d files; the report has %d; want 3", progress.files, report.DiskSearch.Files)
	}
}
