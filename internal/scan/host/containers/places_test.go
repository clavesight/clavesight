package containers

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func writePlace(t *testing.T, root, name, text string) {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPlaces(t *testing.T) {
	root := t.TempDir()
	writePlace(t, root, "etc/docker/daemon.json", `{"data-root": "/srv/docker/", "proxies": {"http-proxy": "x"}}`)
	writePlace(t, root, "home/ann/.config/docker/daemon.json", `{"graph": "/data/ann"}`)
	writePlace(t, root, "etc/containerd/config.toml", "version = 3\n#root = '/no'\nroot = '/srv/containerd' # moved\n[plugins]\nroot = \"/no\"\n")
	writePlace(t, root, "etc/containers/storage.conf", "graphroot = \"/no\"\n[storage]\ndriver = \"overlay\"\n graphroot = \"/srv/podman\"\nrootless_storage_path = \"/data/$USER/pods\"\n[storage.options]\ngraphroot = \"/no\"\n")
	writePlace(t, root, "home/ann/.config/containers/storage.conf", "[storage]\ngraphroot = \"$HOME/pods\"\n")
	writePlace(t, root, "etc/containers/storage.conf.d/50-disk.conf", "[storage]\ngraphroot = \"/srv/added\"\n")
	writePlace(t, root, "etc/crio/crio.conf", "[crio]\nroot = \"/srv/crio\"\n[crio.image]\nroot = \"/no\"\n")
	writePlace(t, root, "etc/crio/crio.conf.d/10-crio.conf", "[crio]\nroot = \"/srv/crio2\"\n")
	writePlace(t, root, "etc/rancher/k3s/config.yaml", "node-label:\n  data-dir: /no\n# data-dir: /no\ndata-dir: /srv/k3s # moved\n")
	writePlace(t, root, "etc/rancher/rke2/config.yaml.d/a.yaml", "\"data-dir\": '/srv/rke2'\n")
	docker := []string{"/var/lib/docker", "/var/snap/docker/common/var-lib-docker", "/srv/docker", "/root/.local/share/docker", "/home/ann/.local/share/docker", "/data/ann"}
	if got := dockerBases(root); !slices.Equal(got, docker) {
		t.Errorf("docker: %q", got)
	}
	want := []string{"/var/lib/containerd", "/var/lib/rancher/k3s/agent/containerd", "/var/lib/rancher/rke2/agent/containerd", "/srv/containerd",
		"/srv/k3s/agent/containerd", "/srv/rke2/agent/containerd"}
	for _, base := range docker {
		want = append(want, base+"/containerd/daemon")
	}
	if got := containerdBases(root); !slices.Equal(got, want) {
		t.Errorf("containerd: %q", got)
	}
	want = []string{"/var/lib/containers/storage", "/srv/podman", "/srv/added", "/srv/crio", "/srv/crio2", "/root/.local/share/containers/storage", "/data/root/pods",
		"/home/ann/.local/share/containers/storage", "/home/ann/pods", "/data/ann/pods"}
	if got := storageBases(root); !slices.Equal(got, want) {
		t.Errorf("storage: %q", got)
	}
}

// Settings that name nothing usable add nothing.
func TestPlacesUnusable(t *testing.T) {
	root := t.TempDir()
	usual := len(dockerBases(root))
	for _, text := range []string{`{`, `{"data-root": 5}`, `{"data-root": "relative"}`, `{"data-root": "/"}`, `{"data-root": "/var/lib/docker"}`, `{"data-root": "/$X"}`} {
		writePlace(t, root, "etc/docker/daemon.json", text)
		if got := dockerBases(root); len(got) != usual {
			t.Errorf("%s: %q", text, got)
		}
	}
	for _, text := range []string{"root", "root =", "root = 5", "root = \"", "[", "=", "[]\nroot = '/x"} {
		tomlValue(text, "", "root") // no panic
	}
}

// The usual folder is often a link to another disk. The files are then named by where they
// really are, as the disk search finds them.
func TestMovedByALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("making a symbolic link needs a right that a Windows account may not have")
	}
	root := t.TempDir()
	id := strings.Repeat("a", 64)
	d := "data/docker/"
	writePlace(t, root, d+"image/overlay2/layerdb/mounts/"+id+"/mount-id", "own")
	writePlace(t, root, d+"containers/"+id+"/config.v2.json", `{"Name":"/web","State":{"Running":true},"Config":{"Labels":{"a":"b"}}}`)
	if err := os.MkdirAll(filepath.Join(root, "var/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../data/docker", filepath.Join(root, "var/lib/docker")); err != nil {
		t.Fatal(err)
	}
	folder, is := Read(root).Of("/data/docker/overlay2/own/diff/usr/lib/libssl.so.3")
	if folder != "/data/docker/overlay2/own/diff" || !strings.HasPrefix(is, "Docker container web") {
		t.Errorf("got %q in %q", is, folder)
	}
	if got := dockerContainerName(root, id); got != "web" {
		t.Errorf("name %q", got)
	}
	if got := RunningLabels(root, func(string) bool { return true }); len(got) != 1 {
		t.Errorf("labels: %v", got)
	}
}
