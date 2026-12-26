// Package containerpaths tells from a file's path that it belongs to a container or an
// image, and not to the machine itself. It goes by the path alone, so that a saved
// report can be asked as well as a machine. (Package scan/host/containers says which
// container or image it is.)
package containerpaths

import (
	"path/filepath"
	"regexp"
	"strings"
)

// tops recognise the folder that is a container's "/".
var tops = []*regexp.Regexp{
	regexp.MustCompile(`^.*?/overlay2/[^/]+/diff`),                                            // Docker
	regexp.MustCompile(`^.*?/storage/overlay/[^/]+/diff`),                                     // Podman, CRI-O
	regexp.MustCompile(`^.*?/overlay/[0-9a-f]{64}/diff`),                                      // the same, moved to a folder of another name
	regexp.MustCompile(`^.*?/storage-pools/[^/]+/containers(-snapshots/[^/]+)?/[^/]+/rootfs`), // Incus
	regexp.MustCompile(`^.*?/snapshots/[0-9]+/fs`),                                            // containerd
	regexp.MustCompile(`^/run/clavesight-mount-[^/]+(/[^/]+)*?/rootfs`),                       // mounted by us (zfs.go)
}

// Top gives the container folder a path is inside, or "" for the host's own
// files.
func Top(path string) string {
	path = filepath.ToSlash(path)
	for _, pattern := range tops {
		top := pattern.FindString(path)
		if top != "" && (len(path) == len(top) || path[len(top)] == '/') {
			return top
		}
	}
	return ""
}

// IsLayer says whether a folder that Top gave is one layer of several, and not all
// the files of a container (Incus). What is in it alone can then mislead: a setting
// may be in another layer.
func IsLayer(top string) bool {
	return !strings.Contains(top, "/storage-pools/") && !strings.HasPrefix(top, "/run/clavesight-mount-")
}
