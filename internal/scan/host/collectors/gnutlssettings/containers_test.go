//go:build !windows

package gnutlssettings

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/gnutlssettings"
)

const (
	storage = "/var/lib/containers/storage/overlay"
	config  = "/etc/gnutls/config"
	gnutls  = "/usr/lib/libgnutls.so.30"
	asks    = "[overrides]\ndefault-priority-string = NORMAL:+GROUP-X25519-MLKEM768\n"
)

// Each image's file: the topmost layer's counts, a link is followed inside the image and
// not on this machine, one with a crypto policy reads the policy's, and an image without
// GnuTLS is left out.
func TestImages(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	layer := func(name string) string { return storage + "/" + name + "/diff" }
	write(t, root, storage+"-layers/layers.json", `[{"id":"base"},{"id":"same","parent":"base"},{"id":"top","parent":"base"},{"id":"link","parent":"base"},{"id":"fedora"},{"id":"other"}]`)
	write(t, root, storage+"-images/images.json", `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["same:1"],"layer":"same"},{"id":"3","names":["top:1"],"layer":"top"},
		{"id":"4","names":["link:1"],"layer":"link"},{"id":"5","names":["fedora:1"],"layer":"fedora"},{"id":"6","names":["other:1"],"layer":"other"}]`)
	write(t, root, layer("base")+gnutls, "")
	write(t, root, layer("base")+config, asks)
	write(t, root, layer("same")+"/etc/hostname", "")
	write(t, root, layer("top")+config, "[overrides]\ndisabled-version = TLS1.3\n")
	write(t, root, layer("link")+"/srv/own", "SYSTEM = NORMAL\n")
	if err := os.MkdirAll(filepath.Join(root, layer("link"), "etc/gnutls"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/srv/own", filepath.Join(root, layer("link")+config)); err != nil {
		t.Fatal(err)
	}
	write(t, root, layer("fedora")+gnutls, "")
	write(t, root, layer("fedora")+config, asks)
	write(t, root, layer("fedora")+policyfiles.GnuTLSFile, "SYSTEM = NONE\n")
	write(t, root, layer("other")+config, asks)

	report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "GnuTLS", Path: layer("base") + gnutls}, {Name: "GnuTLS", Path: layer("fedora") + gnutls}}}
	collectImages(report, root)
	got := map[string]gnutlsreport.InContainers{}
	for _, c := range report.ContainerGnuTLSConfigs {
		got[c.Path] = c
	}
	for path, want := range map[string]struct {
		images  int
		setting string
		system  bool
	}{
		layer("base") + config:                   {2, "default-priority-string = NORMAL:+GROUP-X25519-MLKEM768", false},
		layer("top") + config:                    {1, "disabled-version = TLS1.3", false},
		layer("link") + "/srv/own":               {1, "@SYSTEM = NORMAL", false},
		layer("fedora") + policyfiles.GnuTLSFile: {1, "@SYSTEM = NONE", true},
	} {
		c := got[path]
		if len(c.Images) != want.images || !c.Read || !reflect.DeepEqual(c.Settings, []string{want.setting}) || c.SystemDefault != want.system || c.Container != "" {
			t.Errorf("%s: %+v", path, c)
		}
	}
	if len(got) != 4 {
		t.Errorf("got %+v", report.ContainerGnuTLSConfigs)
	}

	none := &hostreport.Report{}
	if collectImages(none, root); none.ContainerGnuTLSConfigs == nil || len(none.ContainerGnuTLSConfigs) != 0 {
		t.Errorf("without GnuTLS the list is empty, and not missing: %+v", none.ContainerGnuTLSConfigs)
	}
}

// A running container's file is given if it is not its image's, with the programs that
// read it, and in place of what the container's records said.
func TestRunningContainers(t *testing.T) {
	t.Parallel()
	const layer = storage + "/base/diff"
	root := t.TempDir()
	write(t, root, config, asks)
	program := func(name, own string, files ...string) processreport.Process {
		return processreport.Process{Program: "/usr/bin/" + name, Files: files, Settings: map[string]string{gnutlssettings.ConfigVariable: own}}
	}
	for _, test := range []struct {
		name     string
		library  string // a copy of GnuTLS in the container, by its path there
		images   bool   // the file is the image's
		want     int
		programs []string
	}{
		{"mounted", gnutls, false, 1, []string{"app", "serv"}},
		{"the image's own", gnutls, true, 0, nil},
		{"no GnuTLS in it", "", false, 0, nil},
	} {
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "GnuTLS", Path: layer + gnutls}},
			ContainerGnuTLSConfigs: []gnutlsreport.InContainers{{Path: layer + config, Images: [][]string{{layer}}}, {Path: config, Container: "web"}}}
		if test.want == 0 {
			report.ContainerGnuTLSConfigs = report.ContainerGnuTLSConfigs[:1]
		}
		is := func(program, path string) bool {
			return containers.IsAt(program, path) && (program == test.library || program == config && test.images)
		}
		addRunning(report, subject.StartedContainer{Name: "web", Root: root, Is: is, Result: processreport.Result{Processes: []processreport.Process{
			program("serv", "", gnutls), program("app", "", gnutls), program("app", "", gnutls), program("own", "/x", gnutls), program("sh", "")}}})
		got := report.ContainerGnuTLSConfigs[1:]
		if len(got) != test.want {
			t.Errorf("%s: %+v", test.name, got)
		} else if test.want == 1 && (!got[0].Read || got[0].Path != config || !reflect.DeepEqual(got[0].Programs, test.programs) || !reflect.DeepEqual(got[0].Libraries, []string{layer + gnutls})) {
			t.Errorf("%s: %+v", test.name, got)
		}
	}
}
