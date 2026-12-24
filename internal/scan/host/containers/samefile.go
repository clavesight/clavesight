package containers

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
)

// Matcher tells which file on this machine a running container's program is.
//
// The two are one file with two names: "/app" to the container, and
// ".../overlay2/<layer>/diff/app" where the layer it comes from is kept. As the
// layers are stacked (overlayfs), the container's has another device number, so
// os.SameFile says no. Its inode number is the layer's, though, and with that,
// the size, the time of the last change and the name inside the container all the
// same it is the same file. Tried with Docker, Podman (as root and not) and k3s.
//
// Files looked at are remembered, as many containers are compared with the same
// ones.
type Matcher struct{ known map[string]fs.FileInfo }

// Same says whether program, a full path in the container whose files are seen
// under root, is the file at path on this machine: one in a layer, or one of the
// machine's own that is mounted into the container.
func (m *Matcher) Same(root, program, path string) bool {
	theirs, ours := m.look(filepath.Join(root, program)), m.look(path)
	if theirs == nil || ours == nil {
		return false
	}
	if os.SameFile(theirs, ours) {
		return true
	}
	return IsAt(program, path) && inode(theirs) != 0 && inode(theirs) == inode(ours) &&
		theirs.Size() == ours.Size() && theirs.ModTime().Equal(ours.ModTime())
}

// look gives what is known of a file, nil if there is none. A link is not followed,
// as in a container it could lead out of it: two links are compared as links.
func (m *Matcher) look(path string) fs.FileInfo {
	if info, done := m.known[path]; done {
		return info
	}
	info, err := os.Lstat(path)
	if err != nil || info.IsDir() {
		info = nil
	}
	if m.known == nil {
		m.known = map[string]fs.FileInfo{}
	}
	m.known[path] = info
	return info
}

// IsAt says whether a file at path on this machine is in a container's or an
// image's files, and has the name program there.
func IsAt(program, path string) bool {
	top := containerpaths.Top(path)
	return top != "" && top+program == filepath.ToSlash(path)
}
