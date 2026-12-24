package containers

// What is mounted into a container: a file or folder of this machine that takes the
// place of the container's own ("docker run -v /srv/sshd_config:/etc/ssh/sshd_config").
// For a running container /proc shows them. A stopped one has them only in the
// file that its container engine starts it from. That file also has the variables the
// container starts with, which can be passwords: only the mounts are taken from it.
//
// Tried 2026-12-24 with Docker 29 and Podman 5. Not known: the mounts of a Podman
// container that has never been started, and those of containerd and Kubernetes.

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Mount is one of them.
type Mount struct {
	Source      string // on this machine
	Destination string // in the container
}

// dockerContainer gives a Docker container's name, "" if it is not known, and what is
// mounted in it. base is Docker's folder.
func dockerContainer(root, base, id string) (name string, mounts []Mount) {
	var config struct {
		Name        string
		MountPoints map[string]struct{ Type, Source, Destination string }
	}
	if !readJSON(filepath.Join(root, base, "containers", id, "config.v2.json"), &config) {
		return "", nil
	}
	for _, m := range config.MountPoints {
		if m.Type == "bind" || m.Type == "volume" { // a "tmpfs" starts empty
			mounts = append(mounts, Mount{m.Source, m.Destination})
		}
	}
	return strings.TrimPrefix(config.Name, "/"), usable(mounts)
}

// podmanMounts gives what was mounted in a Podman container when it last started.
func podmanMounts(root, base, id string) []Mount {
	var config struct {
		Mounts []struct{ Type, Source, Destination string }
	}
	readJSON(filepath.Join(root, base, "overlay-containers", id, "userdata/config.json"), &config)
	mounts := []Mount{}
	for _, m := range config.Mounts {
		if m.Type == "bind" {
			mounts = append(mounts, Mount{m.Source, m.Destination})
		}
	}
	return usable(mounts)
}

// usable takes out those without full names, and puts the rest in order: one inside
// another comes before it.
func usable(mounts []Mount) []Mount {
	kept := []Mount{}
	for _, m := range mounts {
		m.Destination = path.Clean(m.Destination)
		if path.IsAbs(m.Source) && path.IsAbs(m.Destination) && m.Destination != "/" {
			kept = append(kept, m)
		}
	}
	slices.SortFunc(kept, func(a, b Mount) int { return strings.Compare(b.Destination, a.Destination) })
	return kept
}

// mounted finds a path of the container, given as its parts, in what is mounted
// there. in says whether it is in a mount; info is then nil if the mount does not have
// it. One whose source is gone from this machine is passed over.
func (v *View) mounted(parts []string) (place string, info fs.FileInfo, in bool) {
	inside := "/" + strings.Join(parts, "/")
	for _, m := range v.mounts {
		rest, under := strings.CutPrefix(inside+"/", m.Destination+"/")
		if !under {
			continue
		}
		// A link that is itself the source is followed on this machine, as the
		// engine does. The links inside a mount are the container's to follow.
		source, err := filepath.EvalSymlinks(filepath.Join(v.root, m.Source))
		if err != nil {
			continue
		}
		place = filepath.Join(source, rest)
		info, _ = os.Lstat(place)
		return place, info, true
	}
	return "", nil, false
}

// mountsIn gives the names of what is mounted right in a folder of the container.
func (v *View) mountsIn(folder []string) []string {
	names := []string{}
	for _, m := range v.mounts {
		if path.Dir(m.Destination) == "/"+strings.Join(folder, "/") {
			names = append(names, path.Base(m.Destination))
		}
	}
	return names
}
