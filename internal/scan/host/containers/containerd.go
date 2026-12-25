package containers

// This file names containerd's snapshots (Kubernetes, k3s, RKE2, and Docker's
// containerd image store). containerd keeps each layer and each container's
// own files in a numbered folder, ".../snapshots/7/fs". Two bbolt databases
// (bolt.go) say what the numbers are:
//
//   - the snapshotter's own metadata.db: snapshots/<namespace>/<n>/<name>/id
//     is the folder number. The name is a container's snapshot key for the
//     files it wrote, or the chain ID of a layer ("sha256:...").
//   - containerd's meta.db: <namespace>/containers/<id> has the image, and for
//     Kubernetes the pod's name and namespace in its labels;
//     <namespace>/images/<name>/target is the image's manifest.
//
// The manifest and the image's configuration are files in the content store.
// The configuration lists each layer's diff ID, and a layer's chain ID is
// worked out from those below it (the same rule as Docker's), which is how a
// layer's folder is matched to its image. Nothing is run and nothing is
// written.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// containerdBases are the places containerd keeps its files.
var containerdBases = []string{
	"/var/lib/containerd",
	"/var/lib/rancher/k3s/agent/containerd",
	"/var/lib/rancher/rke2/agent/containerd",
	"/var/lib/docker/containerd/daemon",
}

// metaDatabase is containerd's main database, under a base.
const metaDatabase = "io.containerd.metadata.v1.bolt/meta.db"

const maxBlob = 4 << 20 // manifests and configurations are small

// containerd reads one containerd folder.
func (n *Names) containerd(root, base string) {
	meta, err := openBolt(filepath.Join(root, base, metaDatabase))
	if err != nil {
		return
	}
	v1, ok := meta.root.path("v1")
	if !ok {
		return
	}

	// What each container's snapshot belongs to, and each image's layers.
	containerOf := map[string]string{}   // namespace/snapshot key -> description
	imageLayers := map[string][]string{} // image name -> chain IDs, bottom first
	imageStart := map[string]Start{}     // and what it sets
	v1.buckets(func(namespace string, inside bucket) {
		if records, ok := inside.path("containers"); ok {
			records.buckets(func(id string, record bucket) {
				key, _ := record.value("snapshotKey")
				image, _ := record.value("image")
				containerOf[namespace+"/"+key] = describeContainerdContainer(id, image, labelsOf(record))
			})
		}
		if images, ok := inside.path("images"); ok {
			images.buckets(func(name string, record bucket) {
				if target, ok := record.path("target"); ok {
					digest, _ := target.value("digest")
					if chain, start := imageChain(root, base, digest, 0); len(chain) > 0 {
						imageLayers[namespace+"\x00"+name], imageStart[namespace+"\x00"+name] = chain, start
					}
				}
			})
		}
	})

	// A tag is preferred to the same image's "name@sha256:..." form.
	imagesOf := map[string][]string{} // chain ID -> image names
	var names []string
	for key := range imageLayers {
		names = append(names, key)
	}
	sort.Strings(names)
	for _, key := range names {
		_, name, _ := strings.Cut(key, "\x00")
		for _, chain := range imageLayers[key] {
			if !isDigestName(name) || len(imagesOf[chain]) == 0 {
				imagesOf[chain] = appendOnce(imagesOf[chain], name)
			}
		}
	}

	// The folder number of each snapshot, from each snapshotter's database.
	databases, _ := filepath.Glob(filepath.Join(root, base, "io.containerd.snapshotter.v1.*", "metadata.db"))
	for _, database := range databases {
		snapshotter := filepath.Base(filepath.Dir(database))
		db, err := openBolt(database)
		if err != nil {
			continue
		}
		snapshots, ok := db.root.path("v1", "snapshots")
		if !ok {
			continue
		}
		folderOf := map[string]string{}      // namespace/chain ID or snapshot key -> folder
		parents := map[string]string{}       // the same names -> the one below
		own := map[string]string{}           // a container's snapshot -> what it is
		without := func(key string) string { // the counter, from namespace/counter/name
			if parts := strings.SplitN(key, "/", 3); len(parts) == 3 {
				return parts[0] + "/" + parts[2]
			}
			return ""
		}
		snapshots.buckets(func(key string, record bucket) {
			idBytes, ok := record.value("id")
			id, size := binary.Uvarint([]byte(idBytes))
			if !ok || size <= 0 {
				return
			}
			parts := strings.SplitN(key, "/", 3) // namespace/counter/name
			if len(parts) != 3 {
				return
			}
			folder := base + "/" + snapshotter + "/snapshots/" + strconv.FormatUint(id, 10) + "/fs"
			folderOf[parts[0]+"/"+parts[2]] = folder
			below, _ := record.value("parent")
			parents[parts[0]+"/"+parts[2]] = without(below)
			description := containerOf[parts[0]+"/"+parts[2]]
			if name := dockerSnapshot(root, parts[0], parts[2]); name != "" {
				description = name
			}
			if description != "" {
				own[parts[0]+"/"+parts[2]] = description
			} else if images := imagesOf[parts[2]]; len(images) > 0 {
				n.add(folder, "a layer of "+listNames(images))
			}
		})
		for _, key := range slices.Sorted(maps.Keys(own)) {
			below := layersBelow(parents[key], func(name string) string { return folderOf[name] }, func(name string) string { return parents[name] })
			var mounts []Mount
			var start Start
			if namespace, number, _ := strings.Cut(key, "/"); dockerSnapshot(root, namespace, number) != "" {
				_, mounts, start = dockerContainer(root, "/var/lib/docker", number)
			}
			n.addContainer(own[key], folderOf[key], below, mounts, start)
		}
		// Each image as a list of folders, for judging it on its own.
		for _, key := range names {
			namespace, name, _ := strings.Cut(key, "\x00")
			if hasBetterName(key, imageLayers, imageStart) {
				continue
			}
			layers := []string{}
			for _, chain := range imageLayers[key] {
				if folder, ok := folderOf[namespace+"/"+chain]; ok {
					layers = append(layers, folder)
				}
			}
			if len(layers) == len(imageLayers[key]) {
				n.Images = append(n.Images, Image{Name: "containerd image " + name, Layers: layers, Start: imageStart[key]})
			}
		}
	}
}

// dockerSnapshot names the Docker container that a snapshot has the files of, "" if
// it is not one. Docker calls the snapshot by the container's number, and tells
// containerd of the container only while it runs.
func dockerSnapshot(root, namespace, name string) string {
	if namespace != "moby" || !dockerNumber.MatchString(name) {
		return ""
	}
	if called := dockerContainerName(root, name); called != "" {
		return "Docker container " + called
	}
	return ""
}

var dockerNumber = regexp.MustCompile(`^[0-9a-f]{64}$`)

// containerdPods gives the Kubernetes pod ("namespace/name") of each container
// in containerd's databases, by the container's number.
func containerdPods(root string) map[string]string {
	pods := map[string]string{}
	for _, base := range containerdBases {
		meta, err := openBolt(filepath.Join(root, base, metaDatabase))
		if err != nil {
			continue
		}
		v1, ok := meta.root.path("v1")
		if !ok {
			continue
		}
		v1.buckets(func(_ string, inside bucket) {
			records, _ := inside.path("containers")
			records.buckets(func(id string, record bucket) {
				if pod := podOf(labelsOf(record)); pod != "" {
					pods[id] = pod
				}
			})
		})
	}
	return pods
}

// labelsOf reads the labels of a container's record.
func labelsOf(record bucket) map[string]string {
	labels := map[string]string{}
	if l, ok := record.path("labels"); ok {
		l.each(func(k, v []byte, isBucket bool) { labels[string(k)] = string(v) })
	}
	return labels
}

// podOf gives the Kubernetes pod a container's labels name, "" if none.
func podOf(labels map[string]string) string {
	if labels["io.kubernetes.pod.name"] == "" {
		return ""
	}
	return labels["io.kubernetes.pod.namespace"] + "/" + labels["io.kubernetes.pod.name"]
}

// describeContainerdContainer says what a container's own files belong to.
func describeContainerdContainer(id, image string, labels map[string]string) string {
	pod := podOf(labels)
	text := "container " + short(id)
	switch {
	case labels["io.cri-containerd.kind"] == "sandbox":
		text = "the sandbox of Kubernetes pod " + pod
	case pod != "":
		text = "Kubernetes container " + labels["io.kubernetes.container.name"] + " in pod " + pod
	}
	if image != "" && labels["io.cri-containerd.kind"] != "sandbox" {
		text += " (image " + image + ")"
	}
	return text
}

// imageChain gives the chain IDs of an image's layers, bottom first, and what it sets, from
// its manifest, or the first manifest of an index that was pulled. It
// returns nothing if the files are not there.
func imageChain(root, base, digest string, depth int) ([]string, Start) {
	var document struct {
		Manifests []struct{ Digest string } `json:"manifests"`
		Config    struct {
			Digest      string // a manifest's
			startConfig        // an image's
		} `json:"config"`
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if depth > 2 || !readBlob(root, base, digest, &document) {
		return nil, Start{}
	}
	for _, manifest := range document.Manifests { // an index: one per platform
		if chain, start := imageChain(root, base, manifest.Digest, depth+1); len(chain) > 0 {
			return chain, start
		}
	}
	if document.Config.Digest != "" {
		return imageChain(root, base, document.Config.Digest, depth+1)
	}
	chains := []string{}
	for i, diff := range document.RootFS.DiffIDs {
		if i == 0 {
			chains = append(chains, diff)
			continue
		}
		sum := sha256.Sum256([]byte(chains[i-1] + " " + diff))
		chains = append(chains, "sha256:"+hex.EncodeToString(sum[:]))
	}
	return chains, document.Config.start()
}

// readBlob reads a JSON file of the content store.
func readBlob(root, base, digest string, into any) bool {
	algorithm, hexa, ok := strings.Cut(digest, ":")
	if !ok || algorithm != "sha256" || strings.ContainsAny(hexa, "/\\.") {
		return false
	}
	path := filepath.Join(root, base, "io.containerd.content.v1.content", "blobs", algorithm, hexa)
	if info, err := os.Stat(path); err != nil || info.Size() > maxBlob {
		return false
	}
	data, err := regularfile.ReadLimit(path, maxBlob)
	return err == nil && json.Unmarshal(data, into) == nil
}

// isDigestName says an image name is only a digest ("sha256:..." or
// "name@sha256:..."): the same image has a tag too, unless it was pulled by
// digest.
func isDigestName(name string) bool {
	return strings.Contains(name, "@") || strings.HasPrefix(name, "sha256:")
}

// hasBetterName says whether the image under a key of imageLayers (namespace,
// zero byte, name) is there under a name that says more, so that it is listed
// once. Kubernetes stores an image under its tag, as "name@sha256:..." and as
// "sha256:..."; one that was pulled by digest has no tag.
func hasBetterName(key string, imageLayers map[string][]string, imageStart map[string]Start) bool {
	rank := func(name string) int {
		switch {
		case strings.HasPrefix(name, "sha256:"):
			return 2
		case isDigestName(name):
			return 1
		}
		return 0
	}
	namespace, name, _ := strings.Cut(key, "\x00")
	own := rank(name)
	if own == 0 {
		return false // every tag is listed
	}
	for other, layers := range imageLayers {
		otherNamespace, otherName, _ := strings.Cut(other, "\x00")
		if other == key || otherNamespace != namespace || !slices.Equal(layers, imageLayers[key]) || imageStart[other] != imageStart[key] {
			continue
		}
		if theirs := rank(otherName); theirs < own || (theirs == own && otherName < name) {
			return true
		}
	}
	return false
}

func appendOnce(list []string, text string) []string {
	for _, have := range list {
		if have == text {
			return list
		}
	}
	return append(list, text)
}

// listNames joins image names, three at most.
func listNames(names []string) string {
	containerpaths.SortNames(names)
	if len(names) > containerpaths.MaxNames {
		return "images " + strings.Join(names[:containerpaths.MaxNames], ", ") + " and others"
	}
	if len(names) == 1 {
		return "image " + names[0]
	}
	return "images " + strings.Join(names, ", ")
}
