package regularfile

// Looking about without opening a file. In a running container a link put in
// the way (or swapped for another) must not lead out onto this machine's
// files, so these stay within the container as Open does. As there, links
// that start with "/" are refused: resolve them first.

import (
	"io/fs"
	"os"
	"path/filepath"
)

// Stat is os.Stat.
func Stat(path string) (os.FileInfo, error) {
	parts := runningContainer.FindStringSubmatch(path)
	if parts == nil {
		return os.Stat(path)
	}
	root, err := os.OpenRoot(parts[1])
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(parts[2])
}

// ReadDir is os.ReadDir.
func ReadDir(path string) ([]os.DirEntry, error) {
	parts := runningContainer.FindStringSubmatch(path)
	if parts == nil {
		return os.ReadDir(path)
	}
	root, err := os.OpenRoot(parts[1])
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return fs.ReadDir(root.FS(), filepath.ToSlash(parts[2]))
}

// Glob is filepath.Glob: the files matching a pattern, none if it is not a
// good one.
func Glob(pattern string) []string {
	parts := runningContainer.FindStringSubmatch(pattern)
	if parts == nil {
		matches, _ := filepath.Glob(pattern)
		return matches
	}
	root, err := os.OpenRoot(parts[1])
	if err != nil {
		return nil
	}
	defer root.Close()
	matches, _ := fs.Glob(root.FS(), filepath.ToSlash(parts[2]))
	for i := range matches {
		matches[i] = parts[1] + "/" + matches[i]
	}
	return matches
}
