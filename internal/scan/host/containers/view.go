package containers

// This file reads files the way a program inside a container would.
//
// A container (or an image layer) is a folder on this machine holding its
// own "/". A symbolic link in it such as
// conf/security/java.security -> /etc/java/security/java.security means the
// container's /etc, but opening it from outside would follow it to this
// machine's /etc, and judge the container by the host's files. So every file
// read for something inside a container goes through View.Locate.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// tops recognise the folder that is a container's "/".
var tops = []*regexp.Regexp{
	regexp.MustCompile(`^.*?/overlay2/[^/]+/diff`),                                            // Docker
	regexp.MustCompile(`^.*?/storage/overlay/[^/]+/diff`),                                     // Podman, CRI-O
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

// View is the file system a container sees.
type View struct {
	root   string   // "/" except in tests
	layers []string // the top one first; the first is the one asked about
}

// View gives the view for a file found at path, or nil if it is not inside
// a container. For an image layer, the layers below it are included, and for a
// container's own files its image.
func (n *Names) View(root, path string) *View {
	top := Top(path)
	if top == "" {
		return nil
	}
	view := &View{root: root, layers: []string{top}}
	for _, image := range n.Images {
		for i, layer := range image.Layers {
			if layer == top {
				view.layers = image.from(i)
				return view
			}
		}
	}
	return view
}

// View gives the view of a container made from the image. root is as in
// Names.View.
func (i Image) View(root string) *View {
	return &View{root: root, layers: i.from(len(i.Layers) - 1)}
}

// from gives the layer with this number and all those below it, the top one first, as
// a view has them.
func (i Image) from(layer int) []string {
	layers := append(slices.Clone(i.Below), i.Layers[:layer+1]...)
	slices.Reverse(layers)
	return layers
}

// notFound is a folder that no container has: what is not there is said to be in it.
const notFound = ".clavesight-not-found"

// Locate gives where on this machine to read a file. path is either the
// file's place on this machine (inside the container's folder) or a path as
// the container sees it, such as /etc/java. Symbolic links are followed
// without ever leaving the container. A file that is not there gives a path
// that does not exist, so reading it fails in the usual way. One in a folder
// that this user may not open gives a path that is refused, as it may be there.
func (v *View) Locate(path string) string {
	inside := filepath.ToSlash(path)
	for _, layer := range v.layers {
		if inside == layer || strings.HasPrefix(inside, layer+"/") {
			inside = strings.TrimPrefix(inside, layer)
			break
		}
	}
	missing := filepath.Join(v.root, v.layers[0], notFound, inside)

	todo := strings.Split(inside, "/")
	done := []string{}   // the folders passed through, links resolved
	found := v.layers[0] // the layer holding the last one
	links := 0
	for len(todo) > 0 {
		name := todo[0]
		todo = todo[1:]
		switch name {
		case "", ".":
			continue
		case "..": // never above the container's "/"
			if len(done) > 0 {
				done = done[:len(done)-1]
			}
			continue
		}
		layer, info := v.lookup(done, name)
		if info == nil {
			if refused := v.refused(done, name); refused != "" {
				return refused
			}
			return missing
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(filepath.Join(v.root, layer, filepath.Join(done...), name))
			if links++; err != nil || links > 40 {
				return missing
			}
			// Windows gives a target back with its own separators, so
			// they are turned round before looking at how it starts.
			target = filepath.ToSlash(target)
			if strings.HasPrefix(target, "/") {
				done = done[:0]
			}
			todo = append(strings.Split(target, "/"), todo...)
			continue
		}
		done, found = append(done, name), layer
	}
	return filepath.Join(v.root, found, filepath.Join(done...))
}

// Place gives where on this machine the file or link called path is: links in the
// folders it is in are followed, and it itself is not. It tells which layer's
// openssl.cnf is used, say, where Locate tells which file that leads to. "" if there
// is none.
func (v *View) Place(path string) string {
	folder, found := v.folder(filepath.ToSlash(filepath.Dir(path)))
	if !found {
		return ""
	}
	name := filepath.Base(path)
	layer, info := v.lookup(folder, name)
	if info == nil {
		return ""
	}
	return filepath.Join(v.root, layer, filepath.Join(folder...), name)
}

// Names lists what is in a folder, from all the layers, in order. The error is for
// a layer's folder that this user may not list.
func (v *View) Names(path string) ([]string, error) {
	folder, found := v.folder(path)
	if !found {
		return nil, nil
	}
	names := []string{}
	for _, layer := range v.layers {
		entries, err := os.ReadDir(filepath.Join(v.root, layer, filepath.Join(folder...)))
		if os.IsPermission(err) {
			return nil, err
		}
		for _, entry := range entries {
			// What a layer above deleted, and the marks that say so, are not found.
			if _, info := v.lookup(folder, entry.Name()); info != nil && !strings.HasPrefix(entry.Name(), ".wh.") {
				names = append(names, entry.Name())
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// folder follows the links in a folder's path, and gives its parts from the
// container's "/". found is false if it is in no layer.
func (v *View) folder(path string) (parts []string, found bool) {
	place := filepath.ToSlash(v.Locate(path))
	for _, layer := range v.layers {
		top := filepath.ToSlash(filepath.Join(v.root, layer))
		inside, in := strings.CutPrefix(place+"/", strings.TrimSuffix(top, "/")+"/")
		if !in {
			continue
		}
		if inside = strings.Trim(inside, "/"); inside != "" {
			parts = strings.Split(inside, "/")
		}
		return parts, len(parts) == 0 || parts[0] != notFound
	}
	return nil, false
}

// refused gives the place of name in the folder done if this user may not look
// for it there, and "" otherwise.
func (v *View) refused(done []string, name string) string {
	for _, layer := range v.layers {
		place := filepath.Join(v.root, layer, filepath.Join(done...), name)
		if _, err := os.Lstat(place); os.IsPermission(err) {
			return place
		}
	}
	return ""
}

// lookup finds name in the folder done, in the highest layer that has it.
// info is nil if there is none, or a higher layer deleted it.
func (v *View) lookup(done []string, name string) (string, fs.FileInfo) {
	path := append(slices.Clone(done), name)
	for _, layer := range v.layers {
		info, hides := lookInLayer(filepath.Join(v.root, layer), path)
		if info != nil {
			return layer, info
		}
		if hides {
			break
		}
	}
	return "", nil
}

// lookInLayer looks for a path, given as its parts, in one layer. info is nil
// if the layer does not have it; hides then says whether the layer deleted or
// replaced it, or a folder it is in, so that a lower layer's copy is not seen.
func lookInLayer(layer string, path []string) (info fs.FileInfo, hides bool) {
	at := layer
	for i, part := range path {
		folder := at
		at = filepath.Join(folder, part)
		found, err := os.Lstat(at)
		if os.IsNotExist(err) {
			_, err := os.Lstat(filepath.Join(folder, ".wh."+part))
			return nil, hides || err == nil // with the marker, deleted
		}
		// A character device is how overlayfs marks a deleted file.
		if err != nil || found.Mode()&fs.ModeCharDevice != 0 {
			return nil, true
		}
		if i == len(path)-1 {
			return found, false
		}
		if !found.IsDir() {
			return nil, true // replaced by something that is not a folder
		}
		hides = hides || isOpaque(at)
	}
	return nil, hides
}

// isOpaque says whether a layer's folder replaces the folder of that name in
// the layers below, and is not merged with it: an image that deletes a folder
// and makes it again. overlayfs marks it with an attribute, which only root can
// read ("trusted"; "user" is Podman's without root), and fuse-overlayfs with
// a file.
func isOpaque(folder string) bool {
	if _, err := os.Lstat(filepath.Join(folder, ".wh..wh..opq")); err == nil {
		return true
	}
	return attribute(folder, "trusted.overlay.opaque") == "y" || attribute(folder, "user.overlay.opaque") == "y"
}

// Hidden says whether something found in one layer of an image is hidden by
// the layers above it, which delete or replace it. inside is its path within
// the layer. A folder that a layer above has too is not hidden, as the two are
// merged: an image can add a certificate to the Java of the image it is made
// from.
func Hidden(root, layer string, above []string, inside string) bool {
	parts := strings.Split(strings.Trim(filepath.ToSlash(inside), "/"), "/")
	own, err := os.Lstat(filepath.Join(root, layer, inside))
	folder := err == nil && own.IsDir()
	for _, upper := range above {
		info, hides := lookInLayer(filepath.Join(root, upper), parts)
		if hides {
			return true
		}
		if info != nil && !(folder && info.IsDir() && !isOpaque(filepath.Join(root, upper, inside))) {
			return true
		}
	}
	return false
}

// Rooted gives the view of a folder that is a whole file system's "/": a
// running container's /proc/<pid>/root, or a mounted disk image. A link
// there that starts with "/" means that file system's own files, not this
// machine's.
func Rooted(folder string) *View {
	return &View{layers: []string{filepath.ToSlash(folder)}}
}
