package containerpaths

import "testing"

// Which folder is a container's "/".
func TestTop(t *testing.T) {
	for path, want := range map[string]string{
		"/var/lib/docker/overlay2/ab/diff": "/var/lib/docker/overlay2/ab/diff", "/var/lib/docker/overlay2/ab/diff/etc/x": "/var/lib/docker/overlay2/ab/diff",
		"/var/lib/docker/overlay2/ab/different/x": "", "/var/lib/docker/overlay2/ab/merged/x": "", "/usr/lib/x": "",
		// Podman's folder may have any name, but not a layer's.
		"/srv/pods/overlay/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/diff/etc/x": "/srv/pods/overlay/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/diff", "/srv/overlay/ab/diff/x": "",
	} {
		if got := Top(path); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
}

// Incus keeps all the files of a container in one folder; the others keep layers.
func TestIsLayer(t *testing.T) {
	for path, want := range map[string]bool{
		"/var/lib/docker/overlay2/ab/diff/etc/x":                                                        true,
		"/var/lib/containers/storage/overlay/ab/diff/etc/x":                                             true,
		"/srv/pods/overlay/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/diff/etc/x": true,
		"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/etc/x":              true,
		"/var/lib/incus/storage-pools/default/containers/web/rootfs/etc/x":                              false,
		"/var/lib/incus/storage-pools/default/containers-snapshots/web/first/rootfs/etc/x":              false,
		"/run/clavesight-mount-41-a/web/rootfs/etc/x":                                                   false,
	} {
		top := Top(path)
		if top == "" || path != top+"/etc/x" || IsLayer(top) != want {
			t.Errorf("%s: top %q, a layer %v", path, top, !want)
		}
	}
}
