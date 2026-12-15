package certificates

// This file opens files "inside" a root. A root is "" or "/" for this
// machine, or the root of a file system that is not ours: a running
// container's /proc/<pid>/root, or a mounted disk image. Inside such a root
// a symbolic link that starts with "/" means the root's own files (a Docker
// secret, /etc/nginx/ssl/cert.pem -> /run/secrets/cert), so opening it as it
// stands would read this machine's file of that name, or none. Every path
// the readers use is turned into the real place by locate.
//
// All paths the readers use and keep are "inside" paths: they start with
// "/" and mean the same as they would to a program in that file system.

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/containers"
)

// ownMachine says whether root is this machine's own file system.
func ownMachine(root string) bool {
	return root == "" || root == "/"
}

// locate gives where on this machine a path inside root is, with links
// followed the way a program in root would follow them. A path that is not
// there gives one that does not exist.
func locate(root, name string) string {
	if ownMachine(root) {
		return filepath.FromSlash(name)
	}
	return filepath.FromSlash(containers.Rooted(root).Locate(name))
}

// globIn expands a pattern inside root, and gives the matches as paths
// inside root. Only the last parts of the pattern may have wildcards in
// them that matter; the folders before the first one are located first.
func globIn(root, pattern string) []string {
	if ownMachine(root) {
		matches, _ := filepath.Glob(filepath.FromSlash(pattern))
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
	real := locate(root, folder)
	matches, _ := filepath.Glob(filepath.Join(append([]string{real}, parts[first:]...)...))
	found := []string{}
	for _, match := range matches {
		relative := strings.TrimPrefix(filepath.ToSlash(match), filepath.ToSlash(real))
		found = append(found, path.Join(folder, relative))
	}
	return found
}

// statIn is os.Stat for a path inside root.
func statIn(root, name string) (os.FileInfo, error) {
	return os.Stat(locate(root, name))
}

// readDirIn is os.ReadDir for a path inside root.
func readDirIn(root, name string) ([]os.DirEntry, error) {
	return os.ReadDir(locate(root, name))
}
