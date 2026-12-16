package regularfile

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestReadAndItsLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadLimit(path, 5); err != nil || string(data) != "12345" {
		t.Errorf("at the limit: %q, %v", data, err)
	}
	if data, err := ReadLimit(path, 4); err == nil {
		t.Errorf("over the limit: got %q, want an error", data)
	}
	if _, err := Read(path + ".missing"); !os.IsNotExist(err) {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := Read(filepath.Dir(path)); err == nil {
		t.Error("a folder was read")
	}
}

// TestNothingOutsideTheFolder: the protection for running containers, where a
// file can be swapped for a link after its path was worked out.
func TestNothingOutsideTheFolder(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc/inside"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "etc/file")); err != nil {
		t.Skip("links cannot be made here:", err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "folder")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"etc/file", "folder/secret"} {
		if data, err := ReadWithin(dir, name, 100); err == nil {
			t.Errorf("%s: read %q from outside the folder", name, data)
		}
	}
	file, err := OpenWithin(dir, "etc/inside")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if data, _ := io.ReadAll(file); string(data) != "inside" {
		t.Errorf("a file inside: %q", data)
	}
}

// TestRunningContainerPaths checks which paths are opened that way. On Linux
// this process's own /proc/<pid>/root stands for a container's.
func TestRunningContainerPaths(t *testing.T) {
	for path, want := range map[string]string{
		"/proc/123/root/etc/ssl/cert.pem": "etc/ssl/cert.pem",
		"/proc/123/cgroup":                "",
		"/srv/proc/1/root/etc/passwd":     "",
	} {
		got := ""
		if parts := runningContainer.FindStringSubmatch(path); parts != nil {
			got = parts[2]
		}
		if got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	if runtime.GOOS != "linux" {
		return
	}
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("here"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := Read("/proc/self/root" + path); err != nil || string(data) != "here" {
		t.Errorf("an ordinary path: %q, %v", data, err)
	}
	through := "/proc/" + strconv.Itoa(os.Getpid()) + "/root" + path
	if data, err := Read(through); err != nil || string(data) != "here" {
		t.Errorf("%s: %q, %v", through, data, err)
	}
}
