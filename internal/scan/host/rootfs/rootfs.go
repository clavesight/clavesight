// Package rootfs opens files "inside" a root. A root is "" or "/" for this
// machine, or the root of a file system that is not ours: a running
// container's /proc/<pid>/root, or a mounted disk image. Inside such a root
// a symbolic link that starts with "/" means the root's own files (a Docker
// secret, /etc/nginx/ssl/cert.pem -> /run/secrets/cert), so opening it as it
// stands would read this machine's file of that name, or none. Every path
// the readers use is turned into the real place by Locate.
//
// All paths the readers use and keep are "inside" paths: they start with
// "/" and mean the same as they would to a program in that file system.
package rootfs

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// OwnMachine says whether root is this machine's own file system.
func OwnMachine(root string) bool {
	return root == "" || root == "/"
}

// Locate gives where on this machine a path inside root is, with links
// followed the way a program in root would follow them. A path that is not
// there gives one that does not exist.
func Locate(root, name string) string {
	if OwnMachine(root) {
		return filepath.FromSlash(name)
	}
	return filepath.FromSlash(containers.Rooted(root).Locate(name))
}

// Glob expands a pattern inside root, and gives the matches as paths
// inside root. Only the last parts of the pattern may have wildcards in
// them that matter; the folders before the first one are located first.
func Glob(root, pattern string) []string {
	if OwnMachine(root) {
		matches := regularfile.Glob(filepath.FromSlash(pattern))
		for i := range matches {
			matches[i] = filepath.ToSlash(matches[i])
		}
		return matches
	}
	parts := strings.Split(pattern, "/")
	first := len(parts)
	for i, part := range parts {
		if strings.ContainsAny(part, `*?[\`) {
			first = i
			break
		}
	}
	folder := path.Clean("/" + strings.Join(parts[:first], "/"))
	real := Locate(root, folder)
	matches := regularfile.Glob(filepath.Join(append([]string{real}, parts[first:]...)...))
	found := []string{}
	for _, match := range matches {
		relative := strings.TrimPrefix(filepath.ToSlash(match), filepath.ToSlash(real))
		found = append(found, path.Join(folder, relative))
	}
	return found
}

// Stat is os.Stat for a path inside root.
func Stat(root, name string) (os.FileInfo, error) {
	return regularfile.Stat(Locate(root, name))
}

// ReadDir is os.ReadDir for a path inside root.
func ReadDir(root, name string) ([]os.DirEntry, error) {
	return regularfile.ReadDir(Locate(root, name))
}

// ReadFile reads an ordinary file inside root that is no larger than limit.
// A larger one gives no data and no error: it is not what the caller is
// looking for.
func ReadFile(root, name string, limit int64) ([]byte, error) {
	real := Locate(root, name)
	info, err := regularfile.Stat(real)
	if err != nil {
		return nil, err
	}
	if info.Size() > limit { // not read at all
		return nil, nil
	}
	data, err := regularfile.ReadLimit(real, limit)
	if errors.Is(err, regularfile.ErrTooLarge) { // it has grown since
		return nil, nil
	}
	return data, err
}
