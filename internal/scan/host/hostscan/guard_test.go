package hostscan

import (
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// faultyFinder stands for a reader that a file breaks: it panics on every
// file whose name starts "bad", and notes the others it is offered.
type faultyFinder struct {
	subject.Finder // the methods the disk search does not call
	seen           *[]string
}

func (faultyFinder) Name() string { return "faulty" }

func (faultyFinder) Wants(string, fs.DirEntry) bool { return true }

func (f faultyFinder) Recognise(_ *hostreport.Report, path, _ string, _ subject.Found) bool {
	name := filepath.Base(path)
	if strings.HasPrefix(name, "bad") {
		var empty []int
		_ = empty[len(name)]
	}
	*f.seen = append(*f.seen, name)
	return true
}

// TestOneFileDoesNotEndTheDiskSearch checks that a file that stops a reader
// is listed, a few by name and the rest counted, and that the files after it
// are still read.
func TestOneFileDoesNotEndTheDiskSearch(t *testing.T) {
	log.SetOutput(io.Discard) // the traces of the panics made here
	defer log.SetOutput(os.Stderr)

	folder := t.TempDir()
	const bad = faultsListed + 3
	for i := range bad {
		if err := os.WriteFile(filepath.Join(folder, "bad"+strconv.Itoa(100+i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(folder, "good"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	seen := []string{}
	before := subjects
	defer func() { subjects = before }()
	subjects = subject.Set{Finders: []subject.Finder{faultyFinder{seen: &seen}}}

	report := &hostreport.Report{}
	collectDisk(report, subject.NewWorkspace(), "", []string{folder}, nil, true, false, noProgress{})

	if len(seen) != 1 || seen[0] != "good" {
		t.Errorf("files read after the faults: %q", seen)
	}
	if len(report.Problems) != faultsListed+1 {
		t.Fatalf("%d problems, want %d: %q", len(report.Problems), faultsListed+1, report.Problems)
	}
	first, last := report.Problems[0], report.Problems[faultsListed]
	if !strings.Contains(first, "bad100") || !strings.Contains(first, "index out of range") {
		t.Errorf("first problem: %s", first)
	}
	if !strings.HasPrefix(last, "3 more files") {
		t.Errorf("last problem: %s", last)
	}
}

func TestGuard(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)

	report := &hostreport.Report{}
	if !guard(report, "a step", func() {}) || len(report.Problems) != 0 {
		t.Errorf("no fault: %q", report.Problems)
	}
	if guard(report, "a step", func() { panic("broken") }) || len(report.Problems) != 1 ||
		!strings.HasPrefix(report.Problems[0], "a step: ") || !strings.Contains(report.Problems[0], "broken") {
		t.Errorf("a fault: %q", report.Problems)
	}
}
