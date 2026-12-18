package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Messages go through the cleaning writers in messages.go. A file that used
// os.Stderr itself would send a scanned machine's control codes on to the
// terminal.
func TestMessagesAreCleaned(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files found", err)
	}
	for _, file := range files {
		if file == "messages.go" || strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "os.Stderr") {
			t.Errorf("%s writes to os.Stderr: use stderr (messages.go)", file)
		}
	}
}
