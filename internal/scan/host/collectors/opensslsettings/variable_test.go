//go:build !windows

package opensslsettings

import (
	"encoding/base64"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/opensslsettings"
)

// An image that sets OPENSSL_CONF reads the file it names, if there is one, and not
// OpenSSL's own. It has the same layers as the image it was made from, whose answer has to
// stay as it is. What OpenSSL does with each value was seen in Docker, 2026-12-25.
func TestImagesThatNameTheirFile(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	const layer, usual, other = storage + "/base/diff", "/etc/ssl/openssl.cnf", "/srv/other.cnf"
	config := func(id string) string {
		return storage + "-images/" + id + "/=" + base64.StdEncoding.EncodeToString([]byte("sha256:"+id))
	}
	for name, test := range map[string]struct {
		image, container string   // what each sets, as JSON
		child            []string // the files the image that sets it does not read
		want             []string // in the report
	}{
		"nothing set": {image: `[]`, want: []string{layer + usual}},
		"another":     {image: `["A=b","OPENSSL_CONF=/srv/other.cnf"]`, child: []string{layer + usual}, want: []string{layer + other, layer + usual}},
		"empty":       {image: `["OPENSSL_CONF="]`, child: []string{layer + usual}, want: []string{layer + usual}},
		"none there":  {image: `["OPENSSL_CONF=/srv/none.cnf"]`, child: []string{layer + usual}, want: []string{layer + usual}},
		"relative":    {image: `["OPENSSL_CONF=other.cnf"]`, want: []string{layer + other, layer + usual}}, // it counts, and so does the usual one
		"the usual":   {image: `["OPENSSL_CONF=/etc/ssl/openssl.cnf"]`, want: []string{layer + usual}},
		"a container's own": {image: `[]`, container: `["OPENSSL_CONF=/srv/other.cnf"]`,
			want: []string{layer + usual, "Podman container web " + other}},
		"a container's, as its image": {image: `["OPENSSL_CONF=/srv/other.cnf"]`, container: `["OPENSSL_CONF=/srv/other.cnf"]`,
			child: []string{layer + usual}, want: []string{layer + other, layer + usual}},
	} {
		root := t.TempDir()
		texts := map[string]string{
			storage + "-layers/layers.json": `[{"id":"base"},{"id":"own","parent":"base"}]`,
			storage + "-images/images.json": `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["child:1"],"layer":"base"}]`,
			config("1"):                     `{"config":{"Env":["PATH=/bin"]}}`,
			config("2"):                     `{"config":{"WorkingDir":"/srv","Env":` + test.image + `}}`,
			layer + usual:                   chain + "Groups = P-256\n",
			layer + other:                   chain + "Groups = X25519\n",
		}
		if test.container != "" {
			texts[storage+"-containers/containers.json"] = `[{"id":"c","names":["web"],"layer":"own"}]`
			texts[storage+"-containers/c/userdata/config.json"] = `{"process":{"cwd":"/","env":` + test.container + `}}`
		}
		files(t, root, texts)
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: layer + "/usr/lib/libcrypto.so.3", ConfigFolder: "/etc/ssl"}}}
		Collector{}.Collect(report, root, nil)
		got := []string{}
		for _, one := range found(report) {
			file, _, _ := strings.Cut(one, ": ")
			got = append(got, file)
		}
		slices.Sort(got)
		slices.Sort(test.want)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
		unused := func(image string) []string {
			return slices.DeleteFunc((opensslsettings.Subject{}).UnusedIn(report, "Podman image "+image, []string{layer}), func(file string) bool { return file == layer+other })
		}
		if got := unused("child:1"); !slices.Equal(got, test.child) {
			t.Errorf("%s: unused %q, want %q", name, got, test.child)
		}
		if got := unused("base:1"); len(got) > 0 {
			t.Errorf("%s: the first image reads its own file: %q", name, got)
		}
	}
}

// A container that was told to read a file of its image is named, unless its image reads that
// file too. It makes no difference that some other image does.
func TestContainersThatNameAnImagesFile(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	const layer, usual, other = storage + "/base/diff", "/etc/ssl/openssl.cnf", "/srv/other.cnf"
	env := func(value string) string { return `["OPENSSL_CONF=` + value + `"]` }
	for name, test := range map[string]struct {
		first, second, container string // what two images with the same layers set, and a container
		file                     string // the one the container names
		named                    bool
	}{
		"only another image reads it":  {`[]`, env(""), env(usual), usual, true}, // the second is its image, as far as anyone knows
		"its image sets the same":      {`[]`, env(other), env(other), other, false},
		"both images read it":          {`[]`, env(usual), env(usual), usual, false},
		"both read it, and it is told": {`[]`, `[]`, env(usual), usual, false},
		"no image reads it":            {`[]`, `[]`, env(other), other, true},
	} {
		root := t.TempDir()
		files(t, root, map[string]string{
			storage + "-layers/layers.json": `[{"id":"base"},{"id":"own","parent":"base"}]`,
			storage + "-images/images.json": `[{"id":"1","names":["a:1"],"layer":"base"},{"id":"2","names":["b:1"],"layer":"base"}]`,
			storage + "-images/1/=" + base64.StdEncoding.EncodeToString([]byte("sha256:1")): `{"config":{"Env":` + test.first + `}}`,
			storage + "-images/2/=" + base64.StdEncoding.EncodeToString([]byte("sha256:2")): `{"config":{"Env":` + test.second + `}}`,
			storage + "-containers/containers.json":                                         `[{"id":"c","names":["web"],"layer":"own"}]`,
			storage + "-containers/c/userdata/config.json":                                  `{"process":{"cwd":"","env":` + test.container + `}}`,
			layer + usual: chain + "Groups = P-256\n",
			layer + other: chain + "Groups = X25519\n",
		})
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: layer + "/usr/lib/libcrypto.so.3", ConfigFolder: "/etc/ssl"}}}
		Collector{}.Collect(report, root, nil)
		got := []string{}
		for _, c := range report.ContainerOpenSSLConfigs {
			if c.Container != "" {
				got = append(got, c.Container+" "+c.Path)
			}
		}
		want := []string{}
		if test.named {
			want = append(want, "Podman container web "+test.file)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// A container's file that its programs were seen to use is in the report once.
func TestNamedFileOfRunningContainer(t *testing.T) {
	root := t.TempDir()
	files(t, root, map[string]string{"/srv/link.cnf": "-> /srv/other.cnf", "/srv/other.cnf": chain + "Groups = X25519\n"})
	report := &hostreport.Report{}
	report.ContainerOpenSSLConfigs = append(report.ContainerOpenSSLConfigs,
		opensslreport.ContainerConfig{Path: "/srv/other.cnf", Container: "web"}, opensslreport.ContainerConfig{Path: "/srv/other.cnf", Container: "db"})
	addConfigs(report, "web", root, []processreport.Process{{Settings: map[string]string{opensslsettings.ConfigVariable: "/srv/link.cnf"}}})
	dropRepeated(report, subject.StartedContainer{Name: "web", Root: filepath.Clean(root)})
	if got := found(report); len(got) != 1 || !strings.HasPrefix(got[0], "db ") {
		t.Errorf("got %q", got)
	}
}
