package hostscan

import (
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/host/containers"
)

// A later layer's file replaces the one below it.
func TestImageAnswers(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "l/top/usr/lib/libcrypto.so.3"), "new")
	names := &containers.Names{Images: []containers.Image{
		{Name: "old", Layers: []string{"/l/base"}},
		{Name: "updated", Layers: []string{"/l/base", "/l/top"}},
		{Name: "empty", Layers: []string{"/l/other"}},
	}}
	got := imageAnswers([]PQPart{
		{Protocol: "TLS", PostQuantum: ReadyNo, Path: "/l/base/usr/lib/libcrypto.so.3"},
		{Protocol: "TLS", PostQuantum: ReadyYes, Path: "/l/top/usr/lib/libcrypto.so.3"},
	}, names, root)
	answers := map[string]string{}
	for _, image := range got {
		answers[image.Name] = image.TLS
	}
	if answers["old"] != ReadyNo || answers["updated"] != ReadyYes || answers["empty"] != ReadyNone {
		t.Errorf("%v", answers)
	}
}
