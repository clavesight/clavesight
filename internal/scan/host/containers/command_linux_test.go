package containers

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The record is found by the container's number, wherever its runtime keeps it.
func TestCommandOf(t *testing.T) {
	root := t.TempDir()
	id := func(letter string) string { return strings.Repeat(letter, 64) }
	put := func(file, text string) {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const record = `{"process":{"args":["redis-server","/x.conf"],"cwd":"/data","env":["SECRET=x"]}}`
	put("/run/containerd/io.containerd.runtime.v2.task/moby/"+id("a")+"/config.json", record)
	put("/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/"+id("b")+"/config.json", record)
	put("/var/lib/containers/storage/overlay-containers/"+id("c")+"/userdata/config.json", record)
	put("/run/containerd/io.containerd.runtime.v2.task/moby/"+id("d")+"/config.json", `{"process":{}}`)
	for group, known := range map[string]bool{
		"0::/system.slice/docker-" + id("a") + ".scope\n":                               true,
		"0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + id("b") + ".scope\n": true,
		"0::/machine.slice/libpod-" + id("c") + ".scope/container\n":                    true,
		"0::/system.slice/docker-" + id("d") + ".scope\n":                               false,
		"0::/system.slice/docker-" + id("e") + ".scope\n":                               false,
		"0::/system.slice/redis.service\n":                                              false,
	} {
		command, folder := CommandOf(root, group)
		if known != slices.Equal(command, []string{"redis-server", "/x.conf"}) || known != (folder == "/data") {
			t.Errorf("%s: %q in %q", group, command, folder)
		}
	}
}
