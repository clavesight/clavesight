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

// A name may hold a line break. It must not make the path look like one of this
// machine's, whose links are followed anywhere.
func TestLineBreakStaysInARunningContainer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc/<pid>/root")
	}
	folder := filepath.Join(t.TempDir(), "a\nb")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(folder, "out")); err != nil {
		t.Fatal(err)
	}
	inside := "/proc/" + strconv.Itoa(os.Getpid()) + "/root" + folder + "/out"
	if _, err := Stat(inside); err == nil {
		t.Error("Stat followed a link out")
	}
	if _, err := Read(inside); err == nil {
		t.Error("Read followed a link out")
	}
}

// TestNotAnArchive: a file that is missing or not a zip archive is an error.
// The same goes for the looks that a running container's root cannot answer.
func TestNotAnArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jar")
	if _, err := OpenZip(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	if err := os.WriteFile(path, []byte("not an archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenZip(path); !errors.Is(err, zip.ErrFormat) {
		t.Errorf("not an archive: %v", err)
	}

	const gone = "/proc/4294967295/root/etc" // no process has this number
	if _, err := Stat(gone); err == nil {
		t.Error("Stat: a container that has stopped was looked into")
	}
	if _, err := ReadDir(gone); err == nil {
		t.Error("ReadDir: a container that has stopped was looked into")
	}
	if got := Glob(gone + "/*"); len(got) != 0 {
		t.Errorf("Glob: %q", got)
	}
	if _, err := OpenWithin(filepath.Join(path, "missing"), "file"); err == nil {
		t.Error("OpenWithin: a folder that is not there")
	}
}

// TestLooksOnThisMachine: paths that are not a container's are looked at in the
// ordinary way.
func TestLooksOnThisMachine(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "a.conf")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if entries, err := ReadDir(folder); err != nil || len(entries) != 1 {
		t.Errorf("ReadDir: %v, %v", entries, err)
	}
	if got := Glob(filepath.Join(folder, "*.conf")); !slices.Equal(got, []string{path}) {
		t.Errorf("Glob: %q", got)
	}
}
