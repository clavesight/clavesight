package regularfile

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
)

// This process's /proc/<pid>/root is this machine's "/", and is treated as a
// running container's: a link that leaves it is refused.
func TestLooksStayInARunningContainer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc/<pid>/root")
	}
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "a.conf"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(folder, "out")); err != nil {
		t.Fatal(err)
	}
	inside := "/proc/" + strconv.Itoa(os.Getpid()) + "/root" + folder

	if info, err := Stat(inside + "/a.conf"); err != nil || info.Size() != 1 {
		t.Errorf("Stat: %v", err)
	}
	if _, err := Stat(inside + "/out/passwd"); err == nil {
		t.Error("Stat followed a link out")
	}
	if _, err := ReadDir(inside + "/out"); err == nil {
		t.Error("ReadDir followed a link out")
	}
	if entries, err := ReadDir(inside); err != nil || len(entries) != 2 {
		t.Errorf("ReadDir: %v, %v", entries, err)
	}
	if got, want := Glob(inside+"/*.conf"), []string{inside + "/a.conf"}; !slices.Equal(got, want) {
		t.Errorf("Glob: %q, want %q", got, want)
	}
	if got := Glob(inside + "/out/passw*"); len(got) != 0 {
		t.Errorf("Glob followed a link out: %q", got)
	}
}

func TestOpenZip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jar")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	if _, err := writer.Create("META-INF/MANIFEST.MF"); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(writer.Close(), file.Close()); err != nil {
		t.Fatal(err)
	}

	archive, err := OpenZip(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if len(archive.File) != 1 {
		t.Errorf("files: %d", len(archive.File))
	}
	if _, err := OpenZip(filepath.Dir(path)); err == nil {
		t.Error("a folder was opened as an archive")
	}
}
