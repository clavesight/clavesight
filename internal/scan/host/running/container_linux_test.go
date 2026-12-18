package running

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// readCommand splits a command line at its zero bytes, stops at its limit,
// and gives nothing for a file that cannot be read.
func TestReadCommand(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cmdline")
	if err := os.WriteFile(file, []byte("java\x00-jar\x00my app.jar\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readCommand(file); !slices.Equal(got, []string{"java", "-jar", "my app.jar"}) {
		t.Errorf("got %q", got)
	}
	if got := readCommand(file + "-missing"); got != nil {
		t.Errorf("a missing file: %q", got)
	}
	if err := os.WriteFile(file, []byte(strings.Repeat("x", 2*maxCommandLine)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readCommand(file); len(got) != 1 || len(got[0]) != maxCommandLine {
		t.Errorf("a very long command line was not cut at %d bytes", maxCommandLine)
	}
}

// ReadContainer lists those who share a process's view of the file system.
// The test asks about its own parent, so it needs no container: it must
// find that parent and leave out itself.
func TestReadContainer(t *testing.T) {
	result, err := ReadContainer(os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.Readlink("/proc/" + strconv.Itoa(os.Getppid()) + "/exe")
	if err != nil {
		t.Skip("the parent's program cannot be read")
	}
	self, _ := os.Executable()
	found := false
	for _, process := range result.Processes {
		found = found || process.Program == parent
		if process.Program == self {
			t.Error("Clavesight listed itself")
		}
	}
	if !found {
		t.Errorf("the parent (%s) was not found among %d processes", parent, len(result.Processes))
	}
}
