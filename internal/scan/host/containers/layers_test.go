//go:build linux

package containers

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// tree writes files into a folder: a text, or a link's target after "->".
func tree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for path, text := range files {
		full := filepath.Join(root, path)
		err := os.MkdirAll(filepath.Dir(full), 0o755)
		if target, link := strings.CutPrefix(text, "->"); err == nil && link {
			err = os.Symlink(target, full)
		} else if err == nil && strings.HasSuffix(path, "/") {
			err = os.MkdirAll(full, 0o755)
		} else if err == nil {
			err = os.WriteFile(full, []byte(text), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// What a later layer of an image does to the files below it. The cases are
// those of real images built with Docker and Podman; a deleted file is a
// character device there, which only root can make, so the marker file of
// other storage stands for it here.
func TestHidden(t *testing.T) {
	root := t.TempDir()
	tree(t, root, map[string]string{
		"l1/opt/old/lib/libcrypto.so.3": "", "l1/usr/lib/libssl.so.3": "", "l1/usr/lib/jvm/java-17/lib/security/cacerts": "",
		"l1/usr/lib/jvm/java-21/bin/java": "", "l1/etc/ssl/openssl.cnf": "", "l1/srv/app/x.so": "", "l1/data/a/b": "", "l1/deleted": "",

		"l2/opt/.wh.old": "", "l2/usr/lib/libssl.so.3": "newer", "l2/usr/lib/jvm/java-17/lib/security/added": "", // a certificate added to Java
		"l2/usr/lib/jvm/java-21/.wh..wh..opq": "", "l2/etc/ssl/.wh..wh..opq": "", "l2/etc/ssl/new": "", // made again
		"l2/srv/app": "->/opt/app", "l2/data/a": "a file now", "l2/.wh.deleted": "",
	})
	for inside, want := range map[string]bool{
		"opt/old/lib/libcrypto.so.3": true, "usr/lib/libssl.so.3": true, "deleted": true,
		"usr/lib/jvm/java-17": false, "usr/lib/jvm/java-17/lib/security/cacerts": false, "usr/lib/jvm/java-17/": false,
		"usr/lib/jvm/java-21": true, "usr/lib/jvm/java-21/bin/java": true, "etc/ssl/openssl.cnf": true,
		"srv/app/x.so": true, "srv/app": true, "data/a": true, "data/a/b": true,
	} {
		if got := Hidden(root, "/l1", []string{"/l2"}, inside); got != want {
			t.Errorf("%s: hidden %v, want %v", inside, got, want)
		}
	}
	if Hidden(root, "/l1", nil, "deleted") {
		t.Error("nothing is above the top layer")
	}
	// The same rules when a container's file is read through its layers.
	view := &View{root: root, layers: []string{"/l2", "/l1"}}
	for path, want := range map[string]string{
		"/usr/lib/libssl.so.3": "/l2/usr/lib/libssl.so.3", "/usr/lib/jvm/java-17/lib/security/cacerts": "/l1/usr/lib/jvm/java-17/lib/security/cacerts",
		"/etc/ssl/openssl.cnf": "", "/etc/ssl/new": "/l2/etc/ssl/new", "/opt/old/lib/libcrypto.so.3": "", "/data/a/b": "", "/deleted": "", "/usr/lib/jvm/java-21/bin/java": "",
	} {
		got := view.Locate(path)
		if want == "" {
			if _, err := os.Lstat(got); err == nil {
				t.Errorf("%s: read from %s, though deleted", path, got)
			}
		} else if got != filepath.Join(root, want) {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
}

// overlayfs marks a folder that was made again with an attribute.
func TestOpaqueAttribute(t *testing.T) {
	folder := t.TempDir()
	if isOpaque(folder) || attribute(folder, "user.overlay.opaque") != "" {
		t.Error("an ordinary folder")
	}
	if err := unix.Lsetxattr(folder, "user.overlay.opaque", []byte("y"), 0); err != nil {
		t.Skip("no extended attributes here:", err)
	}
	if !isOpaque(folder) {
		t.Error("a folder marked opaque")
	}
	unix.Lsetxattr(folder, "user.overlay.opaque", []byte("a value much longer than any we ask for"), 0)
	if isOpaque(folder) {
		t.Error("another value")
	}
}

const (
	webID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	jobID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// Podman's lists: containers that leave nothing behind are in a list of their
// own, and each user has their own storage.
func TestPodmanLists(t *testing.T) {
	root := t.TempDir()
	const system, user, admin = "var/lib/containers/storage/", "home/ann/.local/share/containers/storage/", "root/.local/share/containers/storage/"
	tree(t, root, map[string]string{
		system + "overlay-layers/layers.json":                  `[{"id":"l1"},{"id":"l2","parent":"l1"},{"id":"loop","parent":"loop"}]`,
		system + "overlay-layers/volatile-layers.json":         `[{"id":"l3","parent":"l2"}]`,
		system + "overlay-images/images.json":                  `[{"id":"sha256:0123456789abcdef","layer":"l2"},{"id":"x","names":["odd"],"layer":"loop"}]`,
		system + "overlay-containers/containers.json":          `[{"id":"` + webID + `","names":["web","web2"],"layer":"l4"},{"id":"none","names":["nofiles"]}]`,
		system + "overlay-containers/volatile-containers.json": `[{"id":"` + jobID + `","names":["job"],"layer":"l3"}]`,
		user + "overlay-containers/containers.json":            `[{"id":"cccc","names":["anns"],"layer":"u1"}]`,
		admin + "overlay-containers/containers.json":           `[{"id":"dddd","layer":"r1"}]`,
	})
	names := Read(root)
	got := []string{}
	for _, image := range names.Images {
		got = append(got, image.Name+" "+strconv.FormatBool(image.Container)+" "+strings.Join(image.Layers, " "))
	}
	const o = "/var/lib/containers/storage/overlay/"
	if want := []string{
		"Podman image 0123456789ab false " + o + "l1/diff " + o + "l2/diff", "Podman image odd false " + o + "loop/diff",
		"Podman container web (its own files) true " + o + "l4/diff", "Podman container job (its own files) true " + o + "l3/diff",
		"Podman container dddd (its own files) true /root/.local/share/containers/storage/overlay/r1/diff",
		"Podman container anns (its own files) true /home/ann/.local/share/containers/storage/overlay/u1/diff",
	}; !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	for path, want := range map[string]string{
		o + "l3/diff/x": "Podman container job", o + "l4/diff/x": "Podman container web",
		"/home/ann/.local/share/containers/storage/overlay/u1/diff/x": "Podman container anns", o + "none/diff/x": "",
	} {
		if _, is := names.Of(path); is != want {
			t.Errorf("%s: %q, want %q", path, is, want)
		}
	}
	for id, want := range map[string]string{webID: "web", jobID: "job", "cccc": "anns", "0123456789abcdef0123": "0123456789ab"} {
		if got := podmanContainerName(root, id); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
}

// Docker's tags, untagged images, missing layers and nameless containers.
func TestDockerNames(t *testing.T) {
	root := t.TempDir()
	const d = "var/lib/docker/image/overlay2/"
	tree(t, root, map[string]string{
		d + "repositories.json":                       `{"Repositories":{"b":{"b@sha256:9":"sha256:one","b:2":"sha256:one"},"a":{"a@sha256:1":"sha256:one","a:9":"sha256:one"},"z":{"z@sha256:7":"sha256:two","y@sha256:7":"sha256:two"}}}`,
		d + "imagedb/content/sha256/one":              `{"rootfs":{"diff_ids":["sha256:aaa","sha256:gone"]}}`,
		d + "imagedb/content/sha256/two":              `{"rootfs":{"diff_ids":["sha256:aaa"]}}`,
		d + "imagedb/content/sha256/3333333333333333": `{"rootfs":{"diff_ids":["sha256:aaa"]}}`,
		d + "imagedb/content/sha256/bad":              `not JSON`,
		d + "layerdb/sha256/aaa/cache-id":             "base\n",
		d + "layerdb/mounts/" + webID + "/mount-id":   "w1",
		d + "layerdb/mounts/nothing/other":            "",
	})
	names := Read(root)
	got := []string{}
	for _, image := range names.Images {
		got = append(got, image.Name+"|"+strings.Join(image.Layers, " "))
	}
	const base = "/var/lib/docker/overlay2/base/diff"
	if want := []string{"Docker image 333333333333 (untagged)|" + base, "Docker image a:9|" + base, "Docker image y@sha256:7|" + base,
		"Docker container aaaaaaaaaaaa (its own files)|/var/lib/docker/overlay2/w1/diff"}; !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if _, is := names.Of(base + "/x"); is != "Docker image 333333333333 (untagged), Docker image a:9, Docker image y@sha256:7" {
		t.Errorf("shared layer: %s", is)
	}
	names.add(base, "Docker image a:9") // twice is once
	names.add(base, "Docker image zz")
	names.add(base, "Docker image zzz")
	if _, is := names.Of(base + "/x"); !strings.HasSuffix(is, "y@sha256:7, 2 others") {
		t.Errorf("many images: %s", is)
	}
}

// The running containers, found in a made-up /proc: this machine's own
// processes, one with a private /tmp (a mount namespace, but our root), and
// containers of several kinds.
func TestFindRunning(t *testing.T) {
	own, proc := t.TempDir(), t.TempDir()
	process := func(pid, namespace, root, group string) {
		tree(t, proc, map[string]string{pid + "/ns/mnt": "->mnt:[" + namespace + "]", pid + "/root": "->" + root, pid + "/cgroup": "0::" + group + "\n"})
	}
	box := func() string { return t.TempDir() }
	tree(t, own, map[string]string{
		"var/lib/docker/containers/" + webID + "/config.v2.json":                 `{"Name":"/web"}`,
		"var/lib/containers/storage/overlay-containers/volatile-containers.json": `[{"id":"` + jobID + `","names":["job"]}]`,
	})
	process("self", "1", own, "/")
	process("1", "1", own, "/init.scope")
	process("20", "2", own, "/system.slice/private-tmp.service")
	web := box()
	process("100", "3", web, "/system.slice/docker-"+webID+".scope")
	process("90", "3", web, "/system.slice/docker-"+webID+".scope") // the older one stands for it
	process("110", "4", box(), "/machine.slice/libpod-"+jobID+".scope/container")
	process("120", "5", box(), "/kubepods/burstable/pod1a2b/"+jobID)
	process("130", "6", box(), "/default/nerdctl-"+webID+".scope")
	process("140", "7", filepath.Join(own, "gone"), "/x")
	process("150", "8", box(), "/system.slice/sandboxed.service")
	process("999", "9", box(), "/")                                      // ourselves
	tree(t, proc, map[string]string{"160/cgroup": "", "sys/kernel": ""}) // one we may not look at
	got := []string{}
	for _, container := range findRunning(proc, own, 999) {
		if container.Root != proc+"/"+strconv.Itoa(container.Pid)+"/root" {
			t.Errorf("root %s", container.Root)
		}
		got = append(got, strconv.Itoa(container.Pid)+" "+container.Name)
	}
	if want := []string{"90 Docker container web", "110 Podman container job", "120 container bbbbbbbbbbbb", "130 container aaaaaaaaaaaa", "150 container (process 150)"}; !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if len(findRunning(filepath.Join(proc, "gone"), own, 1)) != 0 {
		t.Error("no /proc")
	}
}

// Folders left by a scan that was killed are cleared up, and no others.
func TestRemoveStaleFolders(t *testing.T) {
	run := t.TempDir()
	tree(t, run, map[string]string{
		MountFolder + "41-a/m1/": "", MountFolder + "41-a/m2/": "", MountFolder + "42-b/m1/": "", MountFolder + "43-c/m1/file": "",
		MountFolder + "x-d/m1/": "", MountFolder + "0-e/m1/": "", MountFolder + "44/m1/": "", MountFolder + "45-f": "a file", "other/m1/": "",
	})
	unmounted := []string{}
	removeStale(run, func(process int) bool { return process == 42 }, func(folder string) {
		unmounted = append(unmounted, strings.TrimPrefix(folder, run+"/"+MountFolder))
	})
	if !slices.Equal(unmounted, []string{"41-a/m1", "41-a/m2", "43-c/m1"}) {
		t.Errorf("unmounted %v", unmounted)
	}
	left := []string{}
	entries, _ := os.ReadDir(run)
	for _, entry := range entries {
		left = append(left, strings.TrimPrefix(entry.Name(), MountFolder))
	}
	if !slices.Equal(left, []string{"0-e", "42-b", "43-c", "44", "45-f", "x-d", "other"}) {
		t.Errorf("left %v", left)
	}
}

// Which folder is a container's "/".
func TestTop(t *testing.T) {
	for path, want := range map[string]string{
		"/var/lib/docker/overlay2/ab/diff": "/var/lib/docker/overlay2/ab/diff", "/var/lib/docker/overlay2/ab/diff/etc/x": "/var/lib/docker/overlay2/ab/diff",
		"/var/lib/docker/overlay2/ab/different/x": "", "/var/lib/docker/overlay2/ab/merged/x": "", "/usr/lib/x": "",
	} {
		if got := Top(path); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
}

// What is mounted into a container takes the place of its own files, wherever the
// engine keeps its list. The list's variables may be secret, and are not kept.
func TestMounts(t *testing.T) {
	root := t.TempDir()
	const d, own = "var/lib/docker/", "/var/lib/docker/overlay2/w1/diff"
	const p, podmanOwn = "var/lib/containers/storage/", "/var/lib/containers/storage/overlay/top/diff"
	files := map[string]string{
		own[1:] + "/etc/app.conf":        "own",
		own[1:] + "/etc/conf.d/own.conf": "own",
		own[1:] + "/etc/kept.conf":       "own",
		own[1:] + "/etc/gone.conf":       "own",
		own[1:] + "/data/hidden":         "own",
		"srv/app.conf":                   "mounted",
		"srv/extra.conf":                 "mounted",
		"srv/folder/sub/file":            "mounted",
		"srv/inner":                      "inner",
		"etc/secret":                     "host",
		podmanOwn[1:] + "/etc/app.conf":  "own",
		d + "image/overlay2/layerdb/mounts/" + webID + "/mount-id": "w1",
		d + "containers/" + webID + "/config.v2.json": `{"Name":"/web","Config":{"Env":["PASSWORD=x"]},"MountPoints":{
			"/etc/app.conf":{"Type":"bind","Source":"/srv/app.conf","Destination":"/etc/app.conf"},
			"/etc/conf.d/extra.conf":{"Type":"bind","Source":"/srv/extra.conf","Destination":"/etc/conf.d/extra.conf"},
			"/data":{"Type":"volume","Source":"/srv/folder","Destination":"/data/"},
			"/data/sub/in":{"Type":"bind","Source":"/srv/inner","Destination":"/data/sub/in"},
			"/etc/gone.conf":{"Type":"bind","Source":"/srv/gone","Destination":"/etc/gone.conf"},
			"/run":{"Type":"tmpfs","Source":"","Destination":"/run"}}}`,
		p + "overlay-containers/containers.json": `[{"id":"c1","names":["pod"],"layer":"top"}]`,
		p + "overlay-containers/c1/userdata/config.json": `{"process":{"env":["PASSWORD=x"]},"mounts":[
			{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/etc/app.conf","type":"bind","source":"/srv/app.conf"}]}`,
	}
	tree(t, root, files)
	if err := os.Symlink("/etc/secret", filepath.Join(root, "srv/folder/escape")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	names := Read(root)
	read := func(view *View, path string) string {
		data, _ := os.ReadFile(view.Locate(path))
		return string(data)
	}
	view := names.View(root, own+"/etc/app.conf")
	for path, want := range map[string]string{
		"/etc/app.conf": "mounted", own + "/etc/app.conf": "mounted", "/etc/conf.d/../app.conf": "mounted", "/etc/conf.d/extra.conf": "mounted",
		"/etc/conf.d/own.conf": "own", "/etc/kept.conf": "own", "/etc/gone.conf": "own",
		"/data/sub/file": "mounted", "/data/sub/in": "inner", "/data/hidden": "", "/data/escape": "",
	} {
		if got := read(view, path); got != want {
			t.Errorf("%s: read %q, want %q", path, got, want)
		}
	}
	for folder, want := range map[string]string{"/etc/conf.d": "extra.conf own.conf", "/data": "escape sub", "/data/sub": "file in", "/none": ""} {
		if got, err := view.Names(folder); err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s has %q (%v), want %q", folder, got, err, want)
		}
	}
	if got := filepath.ToSlash(view.Place("/etc/app.conf")); !strings.HasSuffix(got, "/srv/app.conf") {
		t.Errorf("its place is %q", got)
	}
	if got := read(names.View(root, podmanOwn+"/etc/app.conf"), "/etc/app.conf"); got != "mounted" {
		t.Errorf("Podman's: read %q", got)
	}
}
