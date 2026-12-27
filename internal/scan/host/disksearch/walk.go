// Package disksearch walks the machine's local disks for the disk search
// ("clavesight host"), handing every file to a function that decides
// whether it is of interest.
//
// What is left out:
//   - folders that are not real files: /proc, /sys, /dev and the like;
//   - network file systems (NFS, SMB), which may be huge, slow, and
//     another machine's files; and in-memory ones (tmpfs);
//   - on Windows, drives other than fixed local disks, the WinSxS
//     store of Windows' own component copies, and Windows.old (the
//     previous system kept after an upgrade);
//   - snapshots of file systems: how the machine was before (snapshot.go);
//   - caches, unless the user asks for them (--include-caches): files a
//     program keeps to save time, which are not installed software
//     (cache.go);
//   - whatever the user asks to leave out (--skip-path), such as a file
//     server's storage area.
//
// On Linux the file system types come from /proc/self/mountinfo
// (mounts_linux.go), and on FreeBSD and macOS from getfsstat
// (mounts_bsd.go); elsewhere a fixed list of folders is left out
// (mounts_other.go, mounts_windows.go). Symbolic links are not followed,
// so nothing is visited twice through a link and the walk cannot loop. A
// folder to start from is the exception: the user asked for what it leads to
// (realStarts).
package disksearch

import (
	"io/fs"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Visit is called for each regular file: path is the system path, entry
// its directory entry.
type Visit func(path string, entry fs.DirEntry)

// Summary says what the walk covered.
type Summary struct {
	Started  []string // where the walk started
	Skipped  []string // folders left out, with the reason
	Folders  int
	Files    int
	Seconds  float64
	NotRead  int      // folders that could not be read (permissions)
	Examples []string // the first few of those
}

// maxExamples is how many unreadable folders are named.
const maxExamples = 10

// Walk walks from each start folder (the whole machine if none are given)
// and calls visit for every regular file. root is where the system's
// files are ("/" normally; tests use a folder of samples). The folders (or
// files) in exclude are not looked at, even if they are also in starts.
// Caches (cache.go) are left out unless includeCaches is set.
func Walk(root string, starts, exclude []string, includeCaches bool, visit Visit) Summary {
	began := time.Now()
	summary := Summary{Started: []string{}, Skipped: []string{}, Examples: []string{}}
	if len(starts) == 0 {
		starts = defaultStarts()
	}
	skips := skipFolders(root)
	skipped := map[string]bool{}
	excluded := excludedPaths(root, exclude)

	for _, start := range realStarts(root, starts) {
		if parent, inside := excludedParent(excluded, start); inside {
			summary.Skipped = append(summary.Skipped, start+" (inside "+parent+", left out with --skip-path)")
			continue
		}
		summary.Started = append(summary.Started, start)
		filepath.WalkDir(inRoot(root, start), func(full string, entry fs.DirEntry, err error) error {
			path := systemPath(root, full)
			if err != nil {
				if entry == nil || entry.IsDir() {
					summary.NotRead++
					if len(summary.Examples) < maxExamples {
						summary.Examples = append(summary.Examples, path)
					}
				}
				return nil // carry on with the rest
			}
			if excluded[comparable(path)] {
				if !skipped[path] {
					skipped[path] = true
					summary.Skipped = append(summary.Skipped, path+" (left out with --skip-path)")
				}
				if entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if entry.IsDir() {
				reason, skip := skips[path]
				if !skip {
					reason, skip = snapshotReason(path)
				}
				if !skip && !includeCaches {
					reason, skip = cacheReason(path)
				}
				if skip && path != start {
					if !skipped[path] {
						skipped[path] = true
						summary.Skipped = append(summary.Skipped, path+" ("+reason+")")
					}
					return fs.SkipDir
				}
				summary.Folders++
				return nil
			}
			if entry.Type().IsRegular() {
				summary.Files++
				visit(path, entry)
			}
			return nil
		})
	}
	sort.Strings(summary.Skipped)
	summary.Seconds = time.Since(began).Seconds()
	return summary
}

// realStarts gives the folders to start from as the places they really are,
// each once. The walk would stop at once at a start that is a symbolic link,
// having searched nothing: /lib on many Linux systems, /etc and /tmp on a
// Mac. A start whose real place cannot be told stays as it was given.
func realStarts(root string, starts []string) []string {
	result := []string{}
	seen := map[string]bool{}
	for _, start := range starts {
		// Windows takes "C:/x" too. The walk compares the start with the paths it finds,
		// which have the system's own separator.
		start = filepath.FromSlash(start)
		if real, err := filepath.EvalSymlinks(inRoot(root, start)); err == nil {
			// Not if it leads out of the folder of samples of a test.
			if path := systemPath(root, real); inRoot(root, path) == real {
				start = path
			}
		}
		if !seen[comparable(start)] {
			seen[comparable(start)] = true
			result = append(result, start)
		}
	}
	return result
}

// excludedPaths is the set of paths to leave out. The walk does not follow
// symbolic links, so a path given through a link is also added as the
// place it really leads to.
func excludedPaths(root string, exclude []string) map[string]bool {
	excluded := map[string]bool{}
	for _, path := range exclude {
		excluded[comparable(filepath.Clean(path))] = true
		if real, err := filepath.EvalSymlinks(inRoot(root, path)); err == nil {
			excluded[comparable(systemPath(root, real))] = true
		}
	}
	return excluded
}

// excludedParent finds a folder left out that holds the path. (The path
// itself being left out is dealt with by the walk.)
func excludedParent(excluded map[string]bool, path string) (string, bool) {
	for child := filepath.Clean(path); ; child = filepath.Dir(child) {
		parent := filepath.Dir(child)
		if parent == child {
			return "", false // reached the top
		}
		if excluded[comparable(parent)] {
			return parent, true
		}
	}
}

// comparable is a path as it is compared: Windows ignores the difference
// between capital and small letters.
func comparable(path string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}

// inRoot gives where a system path is found (see the same function in
// package java).
func inRoot(root, path string) string {
	if root == "" || root == "/" {
		return path
	}
	return filepath.Join(root, path)
}

// systemPath turns a found path back into a system path.
func systemPath(root, full string) string {
	if root == "" || root == "/" {
		return full
	}
	relative, err := filepath.Rel(root, full)
	if err != nil || strings.HasPrefix(relative, "..") {
		return full
	}
	return string(filepath.Separator) + relative
}
