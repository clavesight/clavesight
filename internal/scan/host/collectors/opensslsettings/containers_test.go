//go:build !windows

package opensslsettings

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/opensslsettings"
)

const chain = "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"

// files writes these files under a folder; a text of "-> x" is a link to x.
func files(t *testing.T, folder string, texts map[string]string) {
	t.Helper()
	for name, text := range texts {
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, link := strings.CutPrefix(text, "-> "); link {
			err = os.Symlink(target, path)
		} else {
			err = os.WriteFile(path, []byte(text), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// found are the files in the report, as "container path: settings".
func found(report *hostreport.Report) []string {
	list := []string{}
	for _, c := range report.ContainerOpenSSLConfigs {
		list = append(list, strings.TrimSpace(c.Container+" "+c.Path)+": "+strings.Join(c.DefaultSettings, "; "))
	}
	return list
}

// The openssl.cnf of images: the topmost layer's counts, a link is followed inside
// the image and the file it leads to is given, a container's own copy is found, and one that sets nothing is left out.
func TestImageConfigs(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	// Two containers have the same file mounted over their image's.
	const mounts = `{"mounts":[{"type":"bind","source":"/srv/o.cnf","destination":"/etc/pki/tls/openssl.cnf"}]}`
	root := t.TempDir()
	files(t, root, map[string]string{
		storage + "-layers/layers.json": `[{"id":"base"},{"id":"bad","parent":"base"},{"id":"link","parent":"base"},{"id":"mended","parent":"bad"},{"id":"quiet"},{"id":"own","parent":"base"},{"id":"m1","parent":"base"},{"id":"m2","parent":"base"}]`,
		storage + "-images/images.json": `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["bad:1"],"layer":"bad"},{"id":"3","names":["link:1"],"layer":"link"},
			{"id":"4","names":["mended:1"],"layer":"mended"},{"id":"5","names":["quiet:1"],"layer":"quiet"}]`,
		storage + "-containers/containers.json":         `[{"id":"c1","names":["changed"],"image":"1","layer":"own"},{"id":"c2","names":["mounted"],"layer":"m1"},{"id":"c3","names":["too"],"layer":"m2"}]`,
		storage + "-containers/c2/userdata/config.json": mounts,
		storage + "-containers/c3/userdata/config.json": mounts,
		"/srv/o.cnf": chain + "Groups = X448\n",
		storage + "/base/diff/etc/pki/tls/openssl.cnf":                               chain + "MinProtocol = TLSv1.2\n",
		storage + "/bad/diff/etc/pki/tls/openssl.cnf":                                chain + "Groups = P-256\n",
		storage + "/link/diff/etc/pki/tls/openssl.cnf":                               "-> /etc/moved/o.cnf",
		storage + "/link/diff/etc/moved/o.cnf":                                       chain + "Groups = X25519\n",
		storage + "/mended/diff/etc/pki/tls/openssl.cnf":                             chain + "Groups = X25519MLKEM768\n",
		storage + "/quiet/diff/etc/pki/tls/openssl.cnf":                              "[other]\nGroups = P-256\n",
		storage + "/own/diff/etc/pki/tls/openssl.cnf":                                chain + "MaxProtocol = TLSv1.2\n",
		"/var/lib/incus/storage-pools/p/containers/i/rootfs/etc/pki/tls/openssl.cnf": chain + "Groups = P-384\n",
		"/etc/moved/o.cnf": chain + "Groups = this machine's own\n",
	})
	library := func(path, name, folder string) softwarereport.Library {
		return softwarereport.Library{Name: name, Path: path + "/usr/lib64/libcrypto.so.3", ConfigFolder: folder}
	}
	const incus = "/var/lib/incus/storage-pools/p/containers/i/rootfs"
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		library("", "OpenSSL", "/etc/pki/tls"), // this machine's: read with the libraries
		library(storage+"/base/diff", "OpenSSL", "/etc/pki/tls"), library(storage+"/quiet/diff", "OpenSSL", "/etc/pki/tls"),
		library(incus, "OpenSSL", "/etc/pki/tls"), library(storage+"/quiet/diff", "OpenSSL", "")}}
	Collector{}.Collect(report, root, nil)
	got := found(report)
	slices.Sort(got)
	want := []string{
		storage + "/bad/diff/etc/pki/tls/openssl.cnf: Groups = P-256",
		storage + "/base/diff/etc/pki/tls/openssl.cnf: MinProtocol = TLSv1.2",
		storage + "/link/diff/etc/moved/o.cnf: Groups = X25519",
		storage + "/mended/diff/etc/pki/tls/openssl.cnf: Groups = X25519MLKEM768",
		storage + "/own/diff/etc/pki/tls/openssl.cnf: MaxProtocol = TLSv1.2",
		incus + "/etc/pki/tls/openssl.cnf: Groups = P-384",
		"Podman container mounted /etc/pki/tls/openssl.cnf: Groups = X448",
		"Podman container too /etc/pki/tls/openssl.cnf: Groups = X448",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(report.Problems) > 0 {
		t.Errorf("problems: %q", report.Problems)
	}
	if paths := (opensslsettings.Subject{}).Paths(report); len(paths) != len(want)-2 { // not those mounted
		t.Errorf("paths: %q", paths)
	}
	// Six of them rule ML-KEM out.
	if parts := (opensslsettings.Subject{}).Stacks(report); len(parts) != 6 || parts[0].PostQuantum != hostreport.ReadyNo || !strings.Contains(parts[0].Why, "for programs that do not set their own") {
		t.Errorf("parts: %+v", parts)
	}
	if properties := (opensslsettings.Subject{}).MachineProperties(report); len(properties) != 6 || !(opensslsettings.Subject{}).Present(report) {
		t.Errorf("properties: %+v", properties)
	}
}

// The name that OpenSSL uses can be a link to the file, as in Debian's images, or the
// other way round, as in AlmaLinux's. The settings are those of the file, wherever it is:
// one mounted into a container, changed there or replaced by an image made from this
// one, and never of the image that only has the link.
func TestSettingsBelongToTheFileThatHasThem(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	const link, file = "/usr/lib/ssl/openssl.cnf", "/etc/ssl/openssl.cnf"
	base := storage + "/base/diff"
	for name, test := range map[string]struct {
		image string // what the image's own file sets
		added map[string]string
		want  []string
	}{
		"mounted": {"", map[string]string{"/srv/o.cnf": chain + "Groups = X448\n",
			storage + "-containers/c/userdata/config.json": `{"mounts":[{"type":"bind","source":"/srv/o.cnf","destination":"` + file + `"}]}`},
			[]string{"Podman container web " + file + ": Groups = X448"}},
		"changed in the container": {"MinProtocol = TLSv1.2\n", map[string]string{storage + "/own/diff" + file: chain + "Groups = P-256\n"},
			[]string{base + file + ": MinProtocol = TLSv1.2", storage + "/own/diff" + file + ": Groups = P-256"}},
		"replaced by another image": {"Groups = P-384\n", map[string]string{storage + "/child/diff" + file: chain + "Groups = X25519MLKEM768\n"},
			[]string{base + file + ": Groups = P-384", storage + "/child/diff" + file + ": Groups = X25519MLKEM768"}},
		"the image's own": {"Groups = P-384\n", nil, []string{base + file + ": Groups = P-384"}},
	} {
		root := t.TempDir()
		files(t, root, map[string]string{
			storage + "-layers/layers.json":         `[{"id":"base"},{"id":"child","parent":"base"},{"id":"own","parent":"base"}]`,
			storage + "-images/images.json":         `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["child:1"],"layer":"child"}]`,
			storage + "-containers/containers.json": `[{"id":"c","names":["web"],"image":"1","layer":"own"}]`,
			storage + "/child/diff/etc/motd":        "", storage + "/own/diff/etc/motd": "",
			base + link: "-> " + file, base + file: chain + test.image,
		})
		files(t, root, test.added)
		report := &hostreport.Report{Libraries: []softwarereport.Library{
			{Name: "OpenSSL", Path: base + "/usr/lib/libcrypto.so.3", ConfigFolder: "/usr/lib/ssl"},
			{Name: "OpenSSL", Path: base + "/opt/libcrypto.so.3", ConfigFolder: "/etc/ssl"}}} // the same file by its other name
		Collector{}.Collect(report, root, nil)
		got := found(report)
		slices.Sort(got)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(test.want, "\n"))
		}
	}
}

// A running container's programs are put with the file mounted there, by whichever
// name it is known, and its image's settings are not taken for the container's.
func TestProgramsOfAMountedFile(t *testing.T) {
	const layer = "/x/overlay2/abc/diff"
	const crypto = "/lib/libcrypto.so.3"
	root := t.TempDir()
	files(t, root, map[string]string{"etc/ssl/openssl.cnf": chain + "Groups = P-256\n", "usr/lib/ssl/openssl.cnf": "-> /etc/ssl/openssl.cnf"})
	report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: layer + crypto, ConfigFolder: "/usr/lib/ssl"}},
		ContainerOpenSSLConfigs: []opensslreport.ContainerConfig{
			{Path: layer + "/etc/ssl/openssl.cnf", DefaultSettings: []string{"Groups = P-384"}},
			{Path: "/etc/ssl/openssl.cnf", Container: "web", DefaultSettings: []string{"Groups = P-256"}}}}
	process := processreport.Process{Program: "/usr/sbin/nginx", Files: []string{"/lib/libssl.so.3", crypto}, Settings: map[string]string{}}
	is := func(program, path string) bool { // the openssl.cnf is not the image's
		return containers.IsAt(program, path) && program == crypto
	}
	addOwnConfigs(report, subject.StartedContainer{Name: "web", Root: root, Is: is, Result: processreport.Result{Processes: []processreport.Process{process}}})
	if got := report.ContainerOpenSSLConfigs; len(got) != 2 || len(got[0].Programs) != 0 || !slices.Equal(got[1].Programs, []string{"nginx"}) {
		t.Errorf("got %+v", got)
	}
}

// The openssl.cnf that a running container's programs read: not that of a program
// with OPENSSL_CONF or without TLS, and not one that is an image's file, which is
// in the report already.
func TestRunningContainerOwnConfigs(t *testing.T) {
	const ssl, crypto, layer = "/lib/libssl.so.3", "/lib/libcrypto.so.3", "/x/overlay2/abc/diff"
	program := func(name, conf string, libraries ...string) processreport.Process {
		p := processreport.Process{Program: "/usr/sbin/" + name, Files: libraries, Settings: map[string]string{}}
		if conf != "" {
			p.Settings[opensslsettings.ConfigVariable] = conf
		}
		return p
	}
	for _, test := range []struct {
		name      string
		text      string // the openssl.cnf
		imageFile bool   // it is the image's own
		processes []processreport.Process
		want      []string
	}{
		{"mounted over the image's", "Groups = P-256\n", false, []processreport.Process{program("nginx", "", ssl, crypto), program("app", "", ssl, crypto), program("nginx", "", ssl, crypto)},
			[]string{"web /etc/ssl/openssl.cnf: Groups = P-256"}},
		{"the image's own", "Groups = P-256\n", true, []processreport.Process{program("nginx", "", ssl, crypto)}, []string{}},
		{"with OPENSSL_CONF", "Groups = P-256\n", false, []processreport.Process{program("nginx", "/other.cnf", ssl, crypto)}, []string{}},
		{"no TLS", "Groups = P-256\n", false, []processreport.Process{program("sshd", "", crypto)}, []string{}},
		{"no settings", "", false, []processreport.Process{program("nginx", "", ssl, crypto)}, []string{}},
	} {
		root := t.TempDir()
		files(t, root, map[string]string{"etc/ssl/openssl.cnf": chain + test.text, "usr/lib/ssl": "-> /etc/ssl"})
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: layer + crypto, ConfigFolder: "/usr/lib/ssl"}}}
		before := 0
		if test.imageFile {
			report.ContainerOpenSSLConfigs = []opensslreport.ContainerConfig{{Path: layer + "/etc/ssl/openssl.cnf", DefaultSettings: []string{"Groups = P-256"}}}
			before = 1
		}
		is := func(program, path string) bool {
			return containers.IsAt(program, path) && (program == crypto || test.imageFile)
		}
		addOwnConfigs(report, subject.StartedContainer{Name: "web", Root: root, Is: is, Result: processreport.Result{Processes: test.processes}})
		report.ContainerOpenSSLConfigs = report.ContainerOpenSSLConfigs[before:]
		got := found(report)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
		if len(got) == 1 {
			if part := (opensslsettings.Subject{}).Stacks(report)[0]; part.What != "OpenSSL configuration of app, nginx in web" || part.Item != "web" {
				t.Errorf("%s: %+v", test.name, part)
			}
			if len((opensslsettings.Subject{}).Paths(report)) != 0 {
				t.Errorf("%s: a path in a running container is not one of this machine's", test.name)
			}
		}
	}
}

// A library that the disk search did not read is read in the container.
func TestConfigFolderFromFile(t *testing.T) {
	root := t.TempDir()
	files(t, root, map[string]string{"lib/libcrypto.so.3": "\x7fELF OpenSSL 3.5.9 9 Dec 2026\x00OPENSSLDIR: \"/opt/ssl\"\x00", "lib/libcrypto.so.1": "nothing"})
	container := subject.StartedContainer{Root: root, Is: func(string, string) bool { return false }}
	for file, want := range map[string]string{"/lib/libcrypto.so.3": "/opt/ssl", "/lib/libcrypto.so.1": "", "/lib/missing.so": ""} {
		if got := configFolder(&hostreport.Report{}, container, file); got != want {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
}

// A file that is mounted into a container is in the report before what runs there is
// looked at, which then adds the programs.
func TestMountedConfigOfRunningContainer(t *testing.T) {
	root := t.TempDir()
	files(t, root, map[string]string{"etc/ssl/openssl.cnf": chain + "Groups = P-256\n"})
	report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: "/x/overlay2/abc/diff/lib/libcrypto.so.3", ConfigFolder: "/etc/ssl"}},
		ContainerOpenSSLConfigs: []opensslreport.ContainerConfig{{Path: "/etc/ssl/openssl.cnf", Container: "web", DefaultSettings: []string{"Groups = P-256"}}}}
	if part := (opensslsettings.Subject{}).Stacks(report)[0]; part.What != "OpenSSL configuration in web" {
		t.Errorf("not running: %+v", part)
	}
	process := processreport.Process{Program: "/usr/sbin/nginx", Files: []string{"/lib/libssl.so.3", "/lib/libcrypto.so.3"}, Settings: map[string]string{}}
	is := func(program, path string) bool {
		return containers.IsAt(program, path) && program == "/lib/libcrypto.so.3"
	}
	addOwnConfigs(report, subject.StartedContainer{Name: "web", Root: root, Is: is, Result: processreport.Result{Processes: []processreport.Process{process}}})
	if got := report.ContainerOpenSSLConfigs; len(got) != 1 || !slices.Equal(got[0].Programs, []string{"nginx"}) {
		t.Errorf("got %+v", got)
	}
}

// A file in a folder that openssl.cnf includes is the entry, and not openssl.cnf: only
// images with the layer that adds it have the setting.
func TestImageIncludedConfigs(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	root := t.TempDir()
	files(t, root, map[string]string{
		storage + "-layers/layers.json":                   `[{"id":"base"},{"id":"added","parent":"base"},{"id":"own","parent":"base"}]`,
		storage + "-images/images.json":                   `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["added:1"],"layer":"added"}]`,
		storage + "-containers/containers.json":           `[{"id":"c1","names":["changed"],"image":"1","layer":"own"}]`,
		storage + "/base/diff/etc/ssl/openssl.cnf":        chain + ".include /etc/ssl/more\n.include named.cnf\n",
		storage + "/added/diff/etc/ssl/more/a.cnf":        "Groups = P-256\n",
		storage + "/own/diff/etc/ssl/more/b.cnf":          "MaxProtocol = TLSv1.2\n",
		"/etc/ssl/more/c.cnf":                             "Groups = this machine's own\n",
		storage + "/base/diff/usr/lib64/libcrypto.so.3":   "",
		storage + "/base/diff/usr/lib64/libcrypto.so.1.1": "",
	})
	report := &hostreport.Report{Libraries: []softwarereport.Library{
		{Name: "OpenSSL", Path: storage + "/base/diff/usr/lib64/libcrypto.so.3", ConfigFolder: "/etc/ssl"},
		{Name: "OpenSSL", Path: storage + "/base/diff/usr/lib64/libcrypto.so.1.1", ConfigFolder: "/etc/ssl"}}}
	Collector{}.Collect(report, root, nil)
	got := found(report)
	slices.Sort(got)
	want := []string{storage + "/added/diff/etc/ssl/more/a.cnf: Groups = P-256", storage + "/own/diff/etc/ssl/more/b.cnf: MaxProtocol = TLSv1.2"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	// The relative name is said for each image and container, once.
	if len(report.Problems) != 3 || !strings.Contains(report.Problems[0], "base:1: `named.cnf`, which `/etc/ssl/openssl.cnf` includes, was not read") {
		t.Errorf("problems: %q", report.Problems)
	}
}

// An image can hold a file in a layer below that its OpenSSL does not read, as the link
// or the openssl.cnf that led to it was replaced or deleted. The six images are as tried
// with Debian's OpenSSL 3.6 on 2026-12-25. Where something could not be read, nobody
// knows what is unused, and the file goes on counting.
func TestUnusedInImages(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	const link, file = "/usr/lib/ssl/openssl.cnf", "/etc/ssl/openssl.cnf"
	const bad = chain + "Groups = P-256\n"
	for name, test := range map[string]struct {
		child map[string]string // what the image made from the first one adds
		want  bool              // whether the first one's file is unused there
	}{
		"nothing changed":       {map[string]string{"/etc/motd": "hello"}, false},
		"link to a good file":   {map[string]string{link: chain + "Groups = X25519MLKEM768\n"}, true},
		"link to an empty file": {map[string]string{link: "[none]\n"}, true},
		"link deleted":          {map[string]string{"/usr/lib/ssl/.wh.openssl.cnf": ""}, true},
		"another way there":     {map[string]string{link: ".include " + file + "\n"}, false},
		"not all read":          {map[string]string{link: ".include named.cnf\n"}, false},
	} {
		for _, unknown := range []bool{false, true} { // another OpenSSL, that does not say where its file is
			root := t.TempDir()
			files(t, root, map[string]string{
				storage + "-layers/layers.json": `[{"id":"base"},{"id":"child","parent":"base"}]`,
				storage + "-images/images.json": `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["child:1"],"layer":"child"}]`,
				storage + "/base/diff" + link:   "-> " + file,
				storage + "/base/diff" + file:   bad,
			})
			for path, text := range test.child {
				files(t, root, map[string]string{storage + "/child/diff" + path: text})
			}
			report := &hostreport.Report{Libraries: []softwarereport.Library{
				{Name: "OpenSSL", Path: storage + "/base/diff/usr/lib/libcrypto.so.3", ConfigFolder: "/usr/lib/ssl"}}}
			if unknown {
				report.Libraries = append(report.Libraries, softwarereport.Library{Name: "OpenSSL", Path: storage + "/child/diff/opt/libcrypto.so.3"})
			}
			Collector{}.Collect(report, root, nil)
			layers := map[string][]string{"base": {storage + "/base/diff"}, "child": {storage + "/base/diff", storage + "/child/diff"}}
			if got := (opensslsettings.Subject{}).UnusedIn(report, "Podman image base:1", layers["base"]); len(got) > 0 {
				t.Errorf("%s: the first image reads its own file: %q", name, got)
			}
			want := []string{}
			if test.want && !unknown {
				want = append(want, storage+"/base/diff"+file)
			}
			if got := (opensslsettings.Subject{}).UnusedIn(report, "Podman image child:1", layers["child"]); !slices.Equal(got, want) {
				t.Errorf("%s, unknown %v: got %q, want %q", name, unknown, got, want)
			}
		}
	}
}
