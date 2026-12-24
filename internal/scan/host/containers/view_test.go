package containers

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// Links and absolute paths inside a container must stay inside it.
func TestViewStaysInContainer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("containers are not looked into on Windows")
	}
	root := t.TempDir()
	base, upper := "/var/lib/docker/overlay2/base/diff", "/var/lib/docker/overlay2/upper/diff"
	write := func(path, text string) {
		full := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(path, target string) {
		full := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.Symlink(target, full); err != nil {
			t.Skip("no symbolic links here:", err)
		}
	}
	write("/etc/settings", "host")
	write("/etc/only-on-host", "host")
	write(base+"/etc/settings", "container")
	link(upper+"/opt/app/absolute", "/etc/settings")
	link(upper+"/opt/app/climbing", "../../../../../../../../etc/settings")
	link(upper+"/opt/app/escape", "/etc/only-on-host")
	link(upper+"/opt/app/loop", "loop")

	names := &Names{Images: []Image{{Name: "image", Layers: []string{base, upper}}}}
	view := names.View(root, upper+"/opt/app/absolute")
	read := func(path string) string {
		data, _ := os.ReadFile(view.Locate(path))
		return string(data)
	}
	for _, path := range []string{upper + "/opt/app/absolute", upper + "/opt/app/climbing", "/etc/settings"} {
		if got := read(path); got != "container" {
			t.Errorf("%s: read %q, want the container's file", path, got)
		}
	}
	for _, path := range []string{upper + "/opt/app/escape", upper + "/opt/app/loop", "/etc/only-on-host"} {
		if got := read(path); got != "" {
			t.Errorf("%s: read %q, want nothing", path, got)
		}
	}
	if names.View(root, "/etc/settings") != nil {
		t.Error("a host file was taken to be in a container")
	}
}

// Place is where a name is, and Locate and Leads what it leads to.
func TestPlace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("containers are not looked into on Windows")
	}
	root := t.TempDir()
	const base, upper = "/var/lib/docker/overlay2/base/diff", "/var/lib/docker/overlay2/upper/diff"
	for _, folder := range []string{base + "/etc/real", upper + "/etc/real"} {
		if err := os.MkdirAll(filepath.Join(root, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, base, "etc/real/target"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for path, target := range map[string]string{base + "/etc/alias": "real", upper + "/etc/real/name": "/etc/real/target"} {
		if err := os.Symlink(target, filepath.Join(root, path)); err != nil {
			t.Skip("no symbolic links here:", err)
		}
	}
	view := (Image{Layers: []string{base, upper}}).View(root)
	for name, want := range map[string]string{
		"/etc/real/target":  base + "/etc/real/target",
		"/etc/alias/target": base + "/etc/real/target",
		"/etc/alias/name":   upper + "/etc/real/name", // the link itself
		"/etc/real/none":    "",
		"/none/at/all":      "",
	} {
		if want != "" {
			want = filepath.Join(root, want)
		}
		if got := view.Place(name); got != want {
			t.Errorf("Place(%s) = %q, want %q", name, got, want)
		}
	}
	if got, want := view.Locate("/etc/alias/name"), filepath.Join(root, base, "etc/real/target"); got != want {
		t.Errorf("Locate = %q, want %q", got, want)
	}
	if inside, place := view.Leads("/etc/alias/name"); inside != "/etc/real/target" || place != filepath.Join(root, base, "etc/real/target") {
		t.Errorf("Leads = %q, %q", inside, place)
	}
	if inside, place := view.Leads("/etc/real/none"); inside != "" || place != "" {
		t.Errorf("Leads, of nothing = %q, %q", inside, place)
	}
}

// TestFolderNames: a folder's names come from every layer, without what a layer above
// deleted, and through links that stay inside.
func TestFolderNames(t *testing.T) {
	root := t.TempDir()
	write := func(name string) {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"l/base/etc/d/b.conf", "l/base/etc/d/gone.conf", "l/base/etc/d/a.conf", "l/top/etc/d/.wh.gone.conf", "l/top/etc/d/c.conf",
		"l/top/etc/d/a.conf", "l/base/etc/e/old", "l/top/etc/e/.wh..wh..opq", "l/top/etc/e/new", "etc/d/host.conf"} {
		write(name)
	}
	if err := os.Symlink("/etc/d", filepath.Join(root, "l/top/etc/link")); err != nil {
		t.Skip(err) // Windows without the right to make links
	}
	view := Image{Layers: []string{"/l/base", "/l/top"}}.View(root)
	for folder, want := range map[string][]string{
		"/etc/d": {"a.conf", "b.conf", "c.conf"}, "/etc/link/": {"a.conf", "b.conf", "c.conf"}, "/etc/e": {"new"}, "/etc/none": nil,
	} {
		if got, err := view.Names(folder); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q, %v, want %q", folder, got, err, want)
		}
	}
}

// A container's own files over its image's: what it changed is seen, and the rest is
// the image's.
func TestContainerView(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"l/base/etc/a", "l/base/etc/b", "l/own/etc/b"} {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	container := Image{Name: "Docker container web" + ownFiles, Layers: []string{"/l/own"}, Container: true, Below: []string{"/l/base"}}
	for name, want := range map[string]string{"/etc/a": "l/base/etc/a", "/etc/b": "l/own/etc/b"} {
		if got := container.View(root).Locate(name); got != filepath.Join(root, want) {
			t.Errorf("%s: %s", name, got)
		}
	}
}
