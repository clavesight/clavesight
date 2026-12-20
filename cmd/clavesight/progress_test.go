package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// errorOutput runs f and gives what it wrote to standard error.
func errorOutput(t *testing.T, f func()) string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	old := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = old }()
	f()
	written, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(written)
}

// Each part of a scan gets a line, redrawn in place, with the files counted
// in it and none carried over to the next.
func TestScanProgressLines(t *testing.T) {
	written := errorOutput(t, func() {
		p := startProgress(time.Hour) // drawn by hand here, not by the timer
		p.Stage("Searching the disks")
		p.File()
		p.File()
		p.Stage("Asking the package manager")
		p.finish()
	})
	want := "Scanning this machine. This can take several minutes.\n" +
		"\r  Searching the disks..." +
		"\r  Searching the disks... 2 files\n" +
		"\r  Asking the package manager..." +
		"\r  Asking the package manager...\n" +
		"Scan finished in 0s.\n\n"
	if written != want {
		t.Errorf("written:\n%q\nwant:\n%q", written, want)
	}
}

// A shorter line drawn over a longer one leaves nothing of it behind.
func TestScanProgressCoversLongerLine(t *testing.T) {
	written := errorOutput(t, func() {
		p := startProgress(time.Hour)
		p.Stage("Searching")
		p.File()
		p.mu.Lock()
		p.draw() // "... 1 file"
		p.files.Store(0)
		p.draw()
		p.mu.Unlock()
		p.finish()
	})
	if !strings.Contains(written, "\r  Searching...       \r") {
		t.Errorf("the longer line was not covered: %q", written)
	}
}

// The timer redraws the line while nothing else happens, as when one large
// file takes a while to read.
func TestScanProgressTimer(t *testing.T) {
	written := errorOutput(t, func() {
		p := startProgress(time.Millisecond)
		p.Stage("Searching")
		time.Sleep(50 * time.Millisecond)
		p.finish()
	})
	if n := strings.Count(written, "\r  Searching..."); n < 3 {
		t.Errorf("drawn %d times, want the timer to have redrawn it: %q", n, written)
	}
}

// A scan nobody is watching says nothing about its progress; a watched one
// does, and leaves standard output to the results.
func TestHostScanProgressOnlyWhenWatched(t *testing.T) {
	folder := t.TempDir()
	old := watched
	defer func() { watched = old }()

	for _, onTerminal := range []bool{false, true} {
		watched = func() bool { return onTerminal }
		var code int
		var written string
		printed := printedBy(t, func() {
			written = errorOutput(t, func() {
				code = hostCommand([]string{"-search-path", folder, "-save", "none"})
			})
		})
		if code != 0 {
			t.Fatalf("watched %v: exit code %d: %s", onTerminal, code, written)
		}
		if shown := strings.Contains(written, "Searching the folders..."); shown != onTerminal {
			t.Errorf("watched %v: standard error was %q", onTerminal, written)
		}
		if strings.Contains(printed, "Searching") {
			t.Errorf("progress reached standard output: %q", printed)
		}
	}
}
