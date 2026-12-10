package hostscan

import (
	"testing"

	"github.com/clavesight/clavesight/host/running"
)

// A file in a container's folder is never "not seen": programs inside
// containers are not looked into.
func TestContainerFilesAlwaysCount(t *testing.T) {
	parts := []PQPart{}
	for _, path := range []string{
		"/var/lib/incus/storage-pools/p/containers/c/rootfs/usr/lib/libcrypto.so.3",
		"/home/a/.local/share/containers/storage/overlay/x/diff/usr/lib/libcrypto.so.3",
		"/var/lib/docker/overlay2/x/diff/usr/lib/libcrypto.so.3",
		"/opt/unused/libcrypto.so.3",
	} {
		parts = append(parts, PQPart{Protocol: "TLS", Path: path, usedFile: path})
	}
	got := markUse(&Report{}, parts, running.Result{})
	for i, part := range got {
		want := ""
		if i == len(got)-1 {
			want = UseNotSeen
		}
		if part.Use != want {
			t.Errorf("%s: %q", part.Path, part.Use)
		}
	}
}
