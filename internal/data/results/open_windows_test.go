package results

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// permissions gives a file's permission list in Windows' text form.
func permissions(t *testing.T, path string) string {
	t.Helper()
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return descriptor.String()
}

// TestNewResultsFileIsPrivate checks that a new results file lists only its
// three readers, takes nothing from its folder, and is added to at the end
// the next time without its permissions changing.
func TestNewResultsFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	for _, line := range []string{"one\n", "two\n"} {
		file, err := openForAppend(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString(line); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "one\ntwo\n" {
		t.Errorf("file holds %q, error %v", data, err)
	}
	list := permissions(t, path)
	if !strings.HasPrefix(list, "D:P") || strings.Count(list, "(A;") != 3 {
		t.Errorf("permissions %s: want a protected list of three entries", list)
	}
	for _, everyone := range []string{";;;WD)", ";;;BU)", ";;;AU)"} {
		if strings.Contains(list, everyone) {
			t.Errorf("permissions %s: others can reach the file", list)
		}
	}
}

// TestExistingResultsFileKeepsItsPermissions checks that a file made by
// someone else is added to as it is.
func TestExistingResultsFileKeepsItsPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := permissions(t, path)
	file, err := openForAppend(path)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	if after := permissions(t, path); after != before {
		t.Errorf("permissions changed from %s to %s", before, after)
	}
}

// TestGuardedOpen checks what an elevated run does with a file that is
// already there.
func TestGuardedOpen(t *testing.T) {
	folder := t.TempDir()
	at := func(name string) string { return filepath.Join(folder, name) }
	for _, name := range []string{"own", "target", "twice"} {
		if err := os.WriteFile(at(name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	owners, err := trustedOwners()
	if err != nil {
		t.Fatal(err)
	}
	refused := func(name string, owners []*windows.SID, want error) {
		t.Helper()
		file, err := openGuarded(at(name), owners)
		if err == nil {
			file.Close()
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}

	file, err := openGuarded(at("own"), owners)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("one\n"); err != nil {
		t.Error(err)
	}
	file.Close()

	nobody, err := windows.CreateWellKnownSid(windows.WinNullSid)
	if err != nil {
		t.Fatal(err)
	}
	refused("own", []*windows.SID{nobody}, errOwner)

	if err := os.Link(at("twice"), at("second")); err != nil {
		t.Fatal(err)
	}
	refused("second", owners, errSecondName)

	// Making a symbolic link needs a right an ordinary user may not have.
	if err := os.Symlink(at("target"), at("link")); err != nil {
		t.Skip("cannot make a symbolic link:", err)
	}
	refused("link", owners, errLink)
	if err := os.Symlink(at("made"), at("dangling")); err != nil {
		t.Fatal(err)
	}
	refused("dangling", owners, errLink)
	if file, err := openForAppend(at("dangling")); err == nil {
		file.Close()
	}
	if _, err := os.Lstat(at("made")); err == nil {
		t.Error("the target of a link was created")
	}
}
