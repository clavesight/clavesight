package containers

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMountSet(t *testing.T) {
	run := t.TempDir()
	unmounted := []string{}
	set := &mountSet{unmount: func(folder string) { unmounted = append(unmounted, folder) }}
	ok := func(string) error { return nil }
	if err := set.add(run, Dataset{Container: "web"}, ok); err != nil {
		t.Fatal(err)
	}
	if err := set.add(run, Dataset{Container: "bad"}, func(string) error { return errors.New("no") }); err == nil {
		t.Error("a failed mount gave no error")
	}
	mounted := set.list()
	if len(mounted) != 1 || mounted[0].Container != "web" {
		t.Fatalf("mounted: %v", mounted)
	}
	set.release()
	set.release()
	if !slices.Equal(unmounted, []string{mounted[0].Folder}) {
		t.Errorf("unmounted: %q", unmounted)
	}
	// Nothing is mounted after a release, and nothing is left behind.
	if err := set.add(run, Dataset{Container: "late"}, ok); err != nil || len(set.list()) != 0 {
		t.Errorf("mounted after release: %v, %v", set.list(), err)
	}
	if entries, _ := os.ReadDir(run); len(entries) != 0 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestRemoveStale(t *testing.T) {
	run := t.TempDir()
	for _, folder := range []string{
		MountFolder + "11-a/1", // its scan has gone
		MountFolder + "22-b/1", // still running
		MountFolder + "33-c/1/kept",
		MountFolder + "old/1", // no process number: left alone
		"other/1",
	} {
		if err := os.MkdirAll(filepath.Join(run, folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	removeStale(run, func(process int) bool { return process == 22 }, func(string) {})
	left := []string{}
	entries, _ := os.ReadDir(run)
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	want := []string{MountFolder + "22-b", MountFolder + "33-c", MountFolder + "old", "other"}
	if !slices.Equal(left, want) {
		t.Errorf("left %q, want %q", left, want)
	}
}
