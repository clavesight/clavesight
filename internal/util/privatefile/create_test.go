package privatefile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestCreate checks that a new file is written to, and that nothing already
// at the name is used: not a file, and not a link, even one that leads
// nowhere (which would otherwise make its target).
func TestCreate(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "report.html")
	file, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"one", "two"} {
		if _, err := file.WriteString(part); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "onetwo" {
		t.Errorf("file holds %q, error %v", data, err)
	}
	if _, err := Create(path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("an existing file: error %v, want fs.ErrExist", err)
	}

	link := filepath.Join(folder, "link.html")
	target := filepath.Join(folder, "target.html")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("cannot make links here:", err)
	}
	if _, err := Create(link); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a link that leads nowhere: error %v, want fs.ErrExist", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Error("the link's target was made")
	}
}
