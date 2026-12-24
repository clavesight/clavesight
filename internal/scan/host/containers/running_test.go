//go:build linux

package containers

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunningName(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := map[string]string{
		"0::/system.slice/docker-" + id + ".scope\n":       "Docker container 0123456789ab",
		"0::/machine.slice/libpod-" + id + ".scope\n":      "Podman container 0123456789ab",
		"0::/lxc.payload.web1/init.scope\n":                "Incus container web1",
		"0::/system.slice/cri-containerd-" + id + ".scope": "container 0123456789ab",
		"0::/user.slice/x.scope\n":                         "container (process 77)",
	}
	for cgroup, want := range tests {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup), 0o600)
		if got := (&runningNames{root: t.TempDir()}).of(dir, 77); got != want {
			t.Errorf("%q: got %q, want %q", cgroup, got, want)
		}
	}
}

// TestRooted: a link that starts with "/" inside a root means the root's own
// file.
func TestRooted(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "run/secrets"), 0o755)
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "run/secrets/cert"), []byte("x"), 0o600)
	if err := os.Symlink("/run/secrets/cert", filepath.Join(root, "etc/cert.pem")); err != nil {
		t.Skip(err)
	}
	if got, want := Rooted(root).Locate("/etc/cert.pem"), filepath.Join(root, "run/secrets/cert"); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// TestKubernetesPodName: the pod's name is its host name and its namespace is
// in the DNS search list.
func TestKubernetesPodName(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "root/etc"), 0o755)
	os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1.slice/cri-containerd-"+id+".scope\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "root/etc/hostname"), []byte("web-7dbb96f679-67ccw\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "root/etc/resolv.conf"), []byte("search default.svc.cluster.local svc.cluster.local cluster.local\nnameserver 10.43.0.10\n"), 0o600)
	if got, want := (&runningNames{root: t.TempDir()}).of(dir, 1), "Kubernetes pod default/web-7dbb96f679-67ccw (container 0123456789ab)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// Not a pod (no search domain): the plain name.
	os.WriteFile(filepath.Join(dir, "root/etc/resolv.conf"), []byte("nameserver 1.1.1.1\n"), 0o600)
	if got, want := (&runningNames{root: t.TempDir()}).of(dir, 1), "container 0123456789ab"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// containerd's records name a pod whose own files do not: one on the machine's
// network has the machine's host name, and Kubernetes' DNS server has DNS
// settings of its own (both seen with k3s 1.37).
func TestPodNameFromContainerd(t *testing.T) {
	const id, other = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	root, dir := t.TempDir(), t.TempDir()
	database := filepath.Join(root, "var/lib/rancher/k3s/agent/containerd", metaDatabase)
	os.MkdirAll(filepath.Dir(database), 0o755)
	os.WriteFile(database, boltFile(t, map[string]any{"v1": map[string]any{
		"empty": map[string]any{},
		"k8s.io": map[string]any{"containers": map[string]any{
			id:    map[string]any{"labels": map[string]any{"io.kubernetes.pod.name": "hostnet", "io.kubernetes.pod.namespace": "shop"}},
			other: map[string]any{"image": "x"},
		}},
	}}), 0o644)
	names := &runningNames{root: root}
	for container, want := range map[string]string{id: "Kubernetes pod shop/hostnet (container 0123456789ab)", other: "container 1123456789ab"} {
		os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-"+container+".scope\n"), 0o600)
		if got := names.of(dir, 1); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// The folder that a container writes to, from the mounts its processes see.
func TestOwnLayer(t *testing.T) {
	const docker = "862 827 0:61 / / rw,relatime - overlay overlay rw,lowerdir=/s/254/fs:/s/245/fs,upperdir=/s/255/fs,workdir=/s/255/work,nouserxattr\n"
	for text, want := range map[string]string{
		docker + "863 862 0:64 / /proc rw - proc proc rw\n": "/s/255/fs",
		"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n":              "",
		// Another overlay inside the container is not its own.
		"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n9 1 0:7 / /x rw - overlay overlay rw,upperdir=/other\n": "",
		docker + "900 862 8:1 / / rw - ext4 /dev/sda1 rw\n":                                          "",
		"": "",
	} {
		folder := t.TempDir()
		if err := os.WriteFile(filepath.Join(folder, "mountinfo"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := ownLayer(folder); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	if got := ownLayer(t.TempDir()); got != "" {
		t.Errorf("no mounts to read: %q", got)
	}
}
