package sysconfig

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/containers"
)

// sshFiles is where the files of an SSH configuration are read from: a folder that
// has the system's files under it, or the layers of an image.
type sshFiles struct {
	// locate gives where on this machine to read a file.
	locate func(name string) string
	// match gives the files that an Include line's pattern names, in name order. The
	// error is for a folder that cannot be listed, which is not an empty one.
	match func(pattern string) ([]string, error)
}

// filesUnder reads from a folder: "/" for this machine.
func filesUnder(root string) sshFiles {
	return sshFiles{
		locate: func(name string) string { return filepath.Join(root, name) },
		match: func(pattern string) ([]string, error) {
			if _, err := os.ReadDir(filepath.Join(root, filepath.Dir(pattern))); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			matches, err := filepath.Glob(filepath.Join(root, pattern))
			if err != nil {
				return nil, nil // not a pattern: it names nothing
			}
			if root != "" && root != "/" {
				for i, match := range matches {
					matches[i] = "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(match, filepath.Clean(root))), "/")
				}
			}
			return matches, nil
		},
	}
}

// filesSeen reads the files as a container sees them. A wildcard counts in the last
// part of a pattern only, which is where configurations have it.
func filesSeen(view *containers.View) sshFiles {
	return sshFiles{locate: view.Locate, match: func(pattern string) ([]string, error) {
		folder, last := path.Split(filepath.ToSlash(pattern))
		names, err := view.Names(folder)
		found := []string{}
		for _, name := range names {
			// As a shell does, "*" leaves out names that start with a dot.
			if matches, _ := path.Match(last, name); matches && (name[0] != '.' || strings.HasPrefix(last, ".")) {
				found = append(found, path.Join(folder, name))
			}
		}
		return found, err
	}}
}

// ReadSSHDConfigIn is ReadNamedSSHDConfig for a container's or an image's file.
func ReadSSHDConfigIn(view *containers.View, path, folder string, given []string) *SSHDConfig {
	return readSSHDConfig(filesSeen(view), path, folder, given)
}

// ReadSSHClientConfigIn is ReadSSHClientConfig for a container's or an image's file.
func ReadSSHClientConfigIn(view *containers.View, path string) *SSHClientConfig {
	return readSSHClientConfig(filesSeen(view), path)
}
