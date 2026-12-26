package disksearch

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Snapshots are left out wherever they are, --include-caches or not, unless the search is told
// to start in them.
func TestWalkLeavesOutSnapshots(t *testing.T) {
	root := t.TempDir()
	for _, file := range []string{
		"usr/lib/now", "home/user/mine", "home/user/snapshots/mine", "home/user/x.snapshots/mine",
		".snapshots/1/snapshot/usr/lib/now", ".snapshots/2/snapshot/usr/lib/old", "home/.snapshots/7/snapshot/user/mine",
		"tank/.zfs/snapshot/daily/old", "timeshift/snapshots/2026-12-26/localhost/old", "run/timeshift-btrfs/snapshots/1/@/old",
	} {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	walk := func(caches bool, starts ...string) ([]string, Summary) {
		found := []string{}
		summary := Walk(root, starts, nil, caches, func(path string, _ fs.DirEntry) { found = append(found, filepath.ToSlash(path)) })
		slices.Sort(found)
		return found, summary
	}
	want := []string{"/home/user/mine", "/home/user/snapshots/mine", "/home/user/x.snapshots/mine", "/usr/lib/now"}
	for _, caches := range []bool{false, true} {
		found, summary := walk(caches, "/")
		if !slices.Equal(found, want) {
			t.Errorf("found %v", found)
		}
		if len(summary.Skipped) != 5 || !strings.Contains(filepath.ToSlash(summary.Skipped[0]), "/.snapshots (snapshots of how the disk was before)") {
			t.Errorf("left out %q", summary.Skipped)
		}
	}
	for _, start := range []string{"/.snapshots/2", "/.snapshots"} {
		if found, _ := walk(false, start); !slices.Contains(found, "/.snapshots/2/snapshot/usr/lib/old") {
			t.Errorf("from %s: %v", start, found)
		}
	}
}
