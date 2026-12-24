// Package containers deals with containers on the machine being scanned:
// saying which image or container a file found by the disk search belongs
// to (this file), and mounting stopped Incus containers on ZFS so they can
// be searched (zfs.go). Nothing is ever run in a container or written to it.
//
// Names are read from files the container tools keep. Nothing is run and
// no tool needs to be working. Reading them normally needs root.
//
//   - Docker (the "overlay2" storage): each layer is a folder; an image is a
//     list of layers, and a layer's ID is worked out from those below it.
//     Docker's newer "containerd image store" is read as containerd below.
//   - containerd (Kubernetes, k3s, RKE2): bbolt databases (containerd.go).
//   - Podman and CRI-O ("containers/storage"): JSON lists of layers, images
//     and containers.
//   - Incus: the container's name is in the path.
package containers

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Names knows which folder belongs to what.
type Names struct {
	folders map[string][]string // layer folder -> descriptions

	// Images lists every image (and container with files of its own).
	Images []Image
}

// Image is an image's or container's layers, the bottom one first. A file
// in a later layer replaces or deletes the same file in an earlier one.
type Image struct {
	Name   string // for example "Docker image alpine:latest"
	Layers []string

	// Container is true for a container's own files, over its image's.
	Container bool
}

// ImagesWith gives the images, and the containers with files of their own, and for
// each of the paths that is in none of them its folder as an image of one layer: a
// container that is one folder (Incus) is in no list, nor is a layer that nothing
// explains.
func (n *Names) ImagesWith(paths []string) []Image {
	images := append([]Image{}, n.Images...)
	listed := map[string]bool{}
	for _, image := range images {
		for _, layer := range image.Layers {
			listed[layer] = true
		}
	}
	for _, path := range paths {
		if top := Top(path); top != "" && !listed[top] {
			listed[top] = true
			images = append(images, Image{Layers: []string{top}})
		}
	}
	return images
}

// Read collects the layer folders. root is "/" except in tests.
func Read(root string) *Names {
	n := &Names{folders: map[string][]string{}}
	n.docker(root, "/var/lib/docker")
	for _, base := range containerdBases {
		n.containerd(root, base) // containerd.go
	}
	for _, base := range storageBases(root) {
		n.storage(root, base)
	}
	return n
}

// storageBases are the places Podman and CRI-O keep their files: the
// machine's own first, then each user's.
func storageBases(root string) []string {
	bases := []string{"/var/lib/containers/storage", "/root/.local/share/containers/storage"}
	users, _ := filepath.Glob(filepath.Join(root, "home/*/.local/share/containers/storage"))
	for _, folder := range users {
		if relative, err := filepath.Rel(root, folder); err == nil {
			bases = append(bases, "/"+filepath.ToSlash(relative))
		}
	}
	return bases
}

// containerdPath is a snapshot of containerd: Kubernetes' node runtime, with
// k3s and RKE2 keeping theirs under their own folders. Which image or
// container a snapshot belongs to is in containerd's database (containerd.go);
// a snapshot that database does not explain is named by its number.
var containerdPath = regexp.MustCompile(`^(.*/io\.containerd\.snapshotter\.v1\.[a-z]+/snapshots/([0-9]+)/fs)/`)

var incusPath = regexp.MustCompile(`^(.*/storage-pools/[^/]+/(containers|containers-snapshots)/([^/]+)(/[^/]+)?/rootfs)/`)

// Of gives the folder a file's container or image is stored in, and what it
// is, for example "Docker image alpine:latest". Both are "" for a file
// that is not in one.
func (n *Names) Of(path string) (folder, is string) {
	if found := incusPath.FindStringSubmatch(path); found != nil {
		if found[2] == "containers-snapshots" {
			return found[1], "a snapshot of Incus container " + found[3]
		}
		return found[1], "Incus container " + found[3]
	}
	if found := containerdPath.FindStringSubmatch(path); found != nil {
		runtime := "containerd"
		switch {
		case strings.Contains(found[1], "/rancher/k3s/"):
			runtime = "k3s's containerd"
		case strings.Contains(found[1], "/rancher/rke2/"):
			runtime = "RKE2's containerd"
		}
		if n != nil && len(n.folders[found[1]]) > 0 {
			return found[1], strings.Join(n.folders[found[1]], ", ")
		}
		return found[1], "a snapshot (" + found[2] + ") of " + runtime
	}
	if n == nil {
		return "", ""
	}
	for folder, names := range n.folders {
		if strings.HasPrefix(path, folder+"/") {
			sort.Strings(names)
			if len(names) > 3 {
				names = append(names[:3:3], fmt.Sprintf("%d others", len(names)-3))
			}
			return folder, strings.Join(names, ", ")
		}
	}
	return "", ""
}

func (n *Names) add(folder, name string) {
	for _, have := range n.folders[folder] {
		if have == name {
			return
		}
	}
	n.folders[folder] = append(n.folders[folder], name)
}

func readJSON(path string, into any) bool {
	data, err := regularfile.Read(path)
	return err == nil && json.Unmarshal(data, into) == nil
}

func readText(path string) string {
	data, _ := regularfile.Read(path)
	return strings.TrimSpace(string(data))
}

func short(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	return id[:min(12, len(id))]
}

// docker reads Docker's overlay2 storage under base.
func (n *Names) docker(root, base string) {
	store := filepath.Join(root, base, "image/overlay2")
	var repositories struct {
		Repositories map[string]map[string]string
	}
	readJSON(filepath.Join(store, "repositories.json"), &repositories)
	tags := map[string]string{} // image ID -> a name for it
	for _, references := range repositories.Repositories {
		for reference, id := range references {
			// Prefer a tag to a digest, and the first in order.
			if have := tags[id]; have == "" || (strings.Contains(have, "@") && !strings.Contains(reference, "@")) ||
				(strings.Contains(have, "@") == strings.Contains(reference, "@") && reference < have) {
				tags[id] = reference
			}
		}
	}

	// layerFolder is where the files of one layer ("chain ID") are.
	layerFolder := func(chain string) string {
		cache := readText(filepath.Join(store, "layerdb/sha256", strings.TrimPrefix(chain, "sha256:"), "cache-id"))
		if cache == "" {
			return ""
		}
		return base + "/overlay2/" + cache + "/diff"
	}
	images, _ := os.ReadDir(filepath.Join(store, "imagedb/content/sha256"))
	for _, entry := range images {
		var image struct {
			RootFS struct {
				DiffIDs []string `json:"diff_ids"`
			} `json:"rootfs"`
		}
		if !readJSON(filepath.Join(store, "imagedb/content/sha256", entry.Name()), &image) {
			continue
		}
		name := tags["sha256:"+entry.Name()]
		if name == "" {
			name = short(entry.Name()) + " (untagged)"
		}
		layers := []string{}
		chain := ""
		for _, diff := range image.RootFS.DiffIDs {
			if chain == "" {
				chain = diff
			} else {
				chain = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(chain+" "+diff)))
			}
			if folder := layerFolder(chain); folder != "" {
				n.add(folder, "Docker image "+name)
				layers = append(layers, folder)
			}
		}
		n.Images = append(n.Images, Image{Name: "Docker image " + name, Layers: layers})
	}

	// What each container has written itself.
	containers, _ := os.ReadDir(filepath.Join(store, "layerdb/mounts"))
	for _, entry := range containers {
		mount := readText(filepath.Join(store, "layerdb/mounts", entry.Name(), "mount-id"))
		var config struct{ Name string }
		readJSON(filepath.Join(root, base, "containers", entry.Name(), "config.v2.json"), &config)
		name := strings.TrimPrefix(config.Name, "/")
		if name == "" {
			name = short(entry.Name())
		}
		if mount != "" {
			n.add(base+"/overlay2/"+mount+"/diff", "Docker container "+name)
			n.Images = append(n.Images, Image{Name: "Docker container " + name + " (its own files)", Layers: []string{base + "/overlay2/" + mount + "/diff"}, Container: true})
		}
	}
}

// storageEntry is a layer, an image or a container in the lists of the
// containers/storage library.
type storageEntry struct {
	ID, Parent, Layer string
	Names             []string
}

// label is the entry's name, or the start of its number.
func (e storageEntry) label() string {
	if len(e.Names) > 0 {
		return e.Names[0]
	}
	return short(e.ID)
}

// storageList reads the lists in one of the library's folders. What belongs to
// a container that is to leave nothing behind ("podman run --rm", and CRI-O's)
// is in a second list, whose name starts with "volatile-".
func storageList(root, base, folder, file string) []storageEntry {
	all := []storageEntry{}
	for _, name := range []string{file, "volatile-" + file} {
		entries := []storageEntry{}
		readJSON(filepath.Join(root, base, folder, name), &entries)
		all = append(all, entries...)
	}
	return all
}

// storage reads the containers/storage library's lists under base.
func (n *Names) storage(root, base string) {
	parents := map[string]string{}
	for _, layer := range storageList(root, base, "overlay-layers", "layers.json") {
		parents[layer.ID] = layer.Parent
	}
	for _, image := range storageList(root, base, "overlay-images", "images.json") {
		// An image's layers are its top one and everything below it.
		seen := map[string]bool{}
		layers := []string{}
		for layer := image.Layer; layer != "" && !seen[layer]; layer = parents[layer] {
			seen[layer] = true
			n.add(base+"/overlay/"+layer+"/diff", "Podman image "+image.label())
			layers = append([]string{base + "/overlay/" + layer + "/diff"}, layers...)
		}
		n.Images = append(n.Images, Image{Name: "Podman image " + image.label(), Layers: layers})
	}
	for _, container := range storageList(root, base, "overlay-containers", "containers.json") {
		if container.Layer != "" {
			n.add(base+"/overlay/"+container.Layer+"/diff", "Podman container "+container.label())
			n.Images = append(n.Images, Image{Name: "Podman container " + container.label() + " (its own files)", Layers: []string{base + "/overlay/" + container.Layer + "/diff"}, Container: true})
		}
	}
}
