package disksearch

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestWalk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Unix one")
	}
	// The real folder: on a Mac the temporary one is reached through a link,
	// and what is found is named by where it really is.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"opt/app/lib/libcrypto.so.3", "opt/app/bin/tool", "proc/1/status", "home/user/notes.txt"} {
		full := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("x"), 0o644)
	}
	os.Symlink("/opt", filepath.Join(root, "link-to-opt")) // links are not followed

	visited := []string{}
	summary := Walk(root, nil, nil, false, func(path string, entry fs.DirEntry) { visited = append(visited, path) })
	sort.Strings(visited)
	if got := strings.Join(visited, " "); got != "/home/user/notes.txt /opt/app/bin/tool /opt/app/lib/libcrypto.so.3" {
		t.Errorf("visited %s", got)
	}
	if summary.Files != 3 || len(summary.Skipped) != 1 || !strings.HasPrefix(summary.Skipped[0], "/proc") {
		t.Errorf("summary %+v", summary)
	}

	// Only the folders asked for.
	visited = nil
	Walk(root, []string{"/opt/app/lib"}, nil, false, func(path string, entry fs.DirEntry) { visited = append(visited, path) })
	if strings.Join(visited, " ") != "/opt/app/lib/libcrypto.so.3" {
		t.Errorf("with a start folder: %v", visited)
	}

	// Folders left out, one of them named through a symbolic link.
	os.Symlink(filepath.Join(root, "home"), filepath.Join(root, "link-to-home"))
	visited = nil
	summary = Walk(root, nil, []string{"/opt/app/lib/", "/link-to-home"}, false, func(path string, entry fs.DirEntry) { visited = append(visited, path) })
	if strings.Join(visited, " ") != "/opt/app/bin/tool" {
		t.Errorf("with folders left out: %v", visited)
	}
	if got := strings.Join(summary.Skipped, "; "); !strings.Contains(got, "/home (left out with --skip-path)") {
		t.Errorf("skipped: %s", got)
	}

	// A folder to search that is inside one left out is not searched.
	visited = nil
	Walk(root, []string{"/opt/app/lib"}, []string{"/opt"}, false, func(path string, entry fs.DirEntry) { visited = append(visited, path) })
	if len(visited) != 0 {
		t.Errorf("searched inside a folder left out: %v", visited)
	}
}

// TestWalkLeavesOutCaches checks that caches are left out, and listed with
// the reason, unless they are asked for; the rest of a home folder is
// still searched.
func TestWalkLeavesOutCaches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the sample layout is a Unix one")
	}
	root := t.TempDir()
	for _, path := range []string{"home/user/bin/tool", "home/user/.cache/go-build/ab/old-program",
		"home/user/go/pkg/mod/golang.org/toolchain/bin/go", "home/user/go/bin/gopls"} {
		full := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("x"), 0o644)
	}

	visited := []string{}
	summary := Walk(root, []string{"/home"}, nil, false, func(path string, entry fs.DirEntry) { visited = append(visited, path) })
	sort.Strings(visited)
	if got := strings.Join(visited, " "); got != "/home/user/bin/tool /home/user/go/bin/gopls" {
		t.Errorf("visited %s", got)
	}
	want := "/home/user/.cache (a cache: --include-caches searches it); /home/user/go/pkg/mod (Go's module cache: --include-caches searches it)"
	if got := strings.Join(summary.Skipped, "; "); got != want {
		t.Errorf("skipped %s", got)
	}

	visited = nil
	Walk(root, []string{"/home"}, nil, true, func(path string, entry fs.DirEntry) { visited = append(visited, path) })
	if len(visited) != 4 {
		t.Errorf("with --include-caches: %v", visited)
	}
}
