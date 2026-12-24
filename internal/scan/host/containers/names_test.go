package containers

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNames(t *testing.T) {
	root := t.TempDir()
	write := func(path, text string) {
		full := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d := "var/lib/docker/image/overlay2/"
	second := fmt.Sprintf("%x", sha256.Sum256([]byte("sha256:aaa sha256:bbb")))
	write(d+"repositories.json", `{"Repositories":{"app":{"app:1":"sha256:img","app@sha256:x":"sha256:img"}}}`)
	write(d+"imagedb/content/sha256/img", `{"rootfs":{"diff_ids":["sha256:aaa","sha256:bbb"]}}`)
	write(d+"layerdb/sha256/aaa/cache-id", "base")
	write(d+"layerdb/sha256/"+second+"/cache-id", "top")
	write(d+"layerdb/mounts/c1/mount-id", "writable")
	write(d+"layerdb/mounts/c1/parent", "sha256:"+second)
	write(d+"layerdb/sha256/"+second+"/parent", "sha256:aaa")
	write(d+"layerdb/mounts/c2/mount-id", "lost")
	write(d+"layerdb/mounts/c2/parent", "sha256:gone")
	write("var/lib/docker/containers/c1/config.v2.json", `{"Name":"/web"}`)
	p := "var/lib/containers/storage/"
	write(p+"overlay-layers/layers.json", `[{"id":"l1"},{"id":"l2","parent":"l1"},{"id":"l3","parent":"l2"},{"id":"round","parent":"round"}]`)
	write(p+"overlay-images/images.json", `[{"id":"i","names":["quay.io/x:2"],"layer":"l2"}]`)
	write(p+"overlay-containers/containers.json", `[{"id":"c","names":["db"],"image":"i","layer":"l3"},{"id":"d","names":["damaged"],"layer":"round"}]`)

	names := Read(root)
	// What each container lies over; not known if a layer is missing.
	const dockerLayers, podmanLayers = "/var/lib/docker/overlay2/", "/var/lib/containers/storage/overlay/"
	below := map[string][]string{
		"Docker container web": {dockerLayers + "base/diff", dockerLayers + "top/diff"}, "Docker container c2": nil,
		"Podman container db": {podmanLayers + "l1/diff", podmanLayers + "l2/diff"}, "Podman container damaged": {podmanLayers + "round/diff"},
	}
	for _, image := range names.Images {
		if !image.Container {
			continue
		}
		want, listed := below[image.ContainerName()]
		if !listed || !slices.Equal(image.Below, want) {
			t.Errorf("%s lies over %q, want %q", image.ContainerName(), image.Below, want)
		}
		delete(below, image.ContainerName())
	}
	if len(below) > 0 {
		t.Errorf("not found: %v", below)
	}
	for _, image := range names.Images {
		if image.Name == "Podman image quay.io/x:2" && !strings.Contains(strings.Join(image.Layers, " "), "l1/diff /var/lib/containers/storage/overlay/l2") {
			t.Errorf("layers not bottom first: %v", image.Layers)
		}
	}
	for path, want := range map[string]string{
		"/var/lib/docker/overlay2/base/diff/usr/lib/libcrypto.so.3":                   "Docker image app:1",
		"/var/lib/docker/overlay2/top/diff/app":                                       "Docker image app:1",
		"/var/lib/docker/overlay2/writable/diff/app":                                  "Docker container web",
		"/var/lib/containers/storage/overlay/l1/diff/x":                               "Podman image quay.io/x:2",
		"/var/lib/incus/storage-pools/default/containers/web1/rootfs/usr/x":           "Incus container web1",
		"/var/lib/incus/storage-pools/p/containers-snapshots/web1/snap0/rootfs/usr/x": "a snapshot of Incus container web1",
		"/usr/lib/libcrypto.so.3":                                                     "",
	} {
		if _, got := names.Of(path); got != want {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
	}
}

// TestContainerdSnapshotNames: a snapshot folder of containerd (also k3s's and
// RKE2's) is named by its number, and a path outside one is not.
func TestContainerdSnapshotNames(t *testing.T) {
	var names *Names
	tests := map[string]string{
		"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/usr/lib/libssl.so.3":               "a snapshot (12) of containerd",
		"/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/29/fs/usr/lib/libx.so": "a snapshot (29) of k3s's containerd",
		"/var/lib/rancher/rke2/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/3/fs/etc/x":           "a snapshot (3) of RKE2's containerd",
		"/usr/lib/libssl.so.3": "",
	}
	for path, want := range tests {
		if _, is := names.Of(path); is != want {
			t.Errorf("%s: got %q, want %q", path, is, want)
		}
	}
}
