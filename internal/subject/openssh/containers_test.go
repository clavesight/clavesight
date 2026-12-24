//go:build !windows

package openssh

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
)

const (
	imageStorage = "/var/lib/containers/storage/overlay"
	sshPolicy    = "/etc/crypto-policies/back-ends/opensshserver.config"
	classicalKex = "KexAlgorithms curve25519-sha256\n"
	hybridKex    = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
)

func put(t *testing.T, root, path, text string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

func putLink(t *testing.T, root, path, target string) {
	t.Helper()
	put(t, root, path+".folder", "")
	if err := os.Symlink(target, filepath.Join(root, path)); err != nil {
		t.Fatal(err)
	}
}

// found offers a program to the finder as the disk search does.
func found(t *testing.T, report *hostreport.Report, root, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(filepath.Join(root, path)))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == filepath.Base(path) && (ContainerFinder{}).Wants(path, entry) {
			ContainerFinder{}.Recognise(report, path, filepath.Join(root, path), nil)
		}
	}
}

// One sshd in a base image, whose settings lead through an Include and a link to the
// crypto policy, all of them inside the image. An image made from it has another
// policy, one has a setting of its own, and one has replaced the program.
func TestOpenSSHInImages(t *testing.T) {
	root := t.TempDir()
	put(t, root, imageStorage+"-layers/layers.json", `[{"id":"base"},{"id":"pq","parent":"base"},{"id":"own","parent":"base"},{"id":"new","parent":"base"},{"id":"box"},{"id":"changed","parent":"base"},{"id":"left","parent":"base"},{"id":"installed","parent":"base"}]`)
	put(t, root, imageStorage+"-images/images.json", `[{"id":"1","names":["base:1"],"layer":"base"},{"id":"2","names":["pq:1"],"layer":"pq"},
		{"id":"3","names":["own:1"],"layer":"own"},{"id":"4","names":["new:1"],"layer":"new"}]`)
	put(t, root, imageStorage+"-containers/containers.json", `[{"id":"9","names":["box"],"layer":"box","image":"1"},{"id":"8","names":["changed"],"layer":"changed"},
		{"id":"7","names":["left"],"layer":"left"},{"id":"6","names":["installed"],"layer":"installed"}]`)
	layer := func(name string) string { return imageStorage + "/" + name + "/diff" }
	const program, shared = "/usr/sbin/sshd", "/usr/share/crypto-policies/DEFAULT/opensshserver.txt"
	put(t, root, layer("base")+program, "OpenSSH_9.9p1")
	put(t, root, layer("base")+"/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
	put(t, root, layer("base")+"/etc/ssh/sshd_config.d/50-redhat.conf", "Include "+sshPolicy+"\n")
	put(t, root, layer("base")+shared, classicalKex)
	putLink(t, root, layer("base")+sshPolicy, shared)
	put(t, root, shared, hybridKex)    // this machine's, which must not be read
	put(t, root, sshPolicy, hybridKex) // nor this
	put(t, root, layer("pq")+sshPolicy, hybridKex)
	put(t, root, layer("own")+"/etc/ssh/sshd_config.d/10-own.conf", "KexAlgorithms ecdh-sha2-nistp256\n")
	put(t, root, layer("new")+program, "OpenSSH_10.0p2")
	put(t, root, layer("box")+program, "OpenSSH_9.9p1")
	// Containers of the base image: one that set another policy, one that did not, and
	// one with a newer program, which has the image's settings.
	put(t, root, layer("changed")+sshPolicy, hybridKex)
	put(t, root, layer("left")+"/etc/motd", "hello")
	put(t, root, layer("installed")+program, "OpenSSH_10.0p2")

	report := &hostreport.Report{}
	for _, name := range []string{"base", "new", "box", "installed"} {
		found(t, report, root, layer(name)+program)
	}
	changed := readImages(report, root)
	if i, found := changed[layer("changed")]; !found || len(changed) != 1 {
		t.Errorf("the containers that set sshd up themselves: %v", changed)
	} else if c := report.ContainerSSH[i]; c.Path != program || c.Container != "Podman container changed" || c.Settings[0].KexSetting != "mlkem768x25519-sha256,curve25519-sha256" {
		t.Errorf("the one that did: %+v", c)
	} else {
		report.ContainerSSH = slices.Delete(report.ContainerSSH, i, i+1)
	}
	got := map[string][]string{}
	for _, p := range report.ContainerSSH {
		for _, s := range p.Settings {
			top := s.Layers[len(s.Layers)-1]
			got[p.Version+" "+strings.TrimPrefix(p.Path, imageStorage)] = append(got[p.Version+" "+strings.TrimPrefix(p.Path, imageStorage)],
				filepath.Base(filepath.Dir(top))+": "+s.KexSetting+" "+s.KexSetIn+s.NotRead)
		}
	}
	want := map[string][]string{
		"9.9 /base/diff/usr/sbin/sshd": {"base: curve25519-sha256 " + sshPolicy, "own: ecdh-sha2-nistp256 /etc/ssh/sshd_config.d/10-own.conf",
			"pq: mlkem768x25519-sha256,curve25519-sha256 " + sshPolicy},
		"10.0 /new/diff/usr/sbin/sshd":       {"new: curve25519-sha256 " + sshPolicy},
		"10.0 /installed/diff/usr/sbin/sshd": {"installed: curve25519-sha256 " + sshPolicy},
		"9.9 /box/diff/usr/sbin/sshd":        {"box:  " + ownFilesUnread},
	}
	if len(got) != len(want) {
		t.Errorf("got %q", got)
	}
	for program, settings := range want {
		slices.Sort(got[program])
		if !slices.Equal(got[program], settings) {
			t.Errorf("%s: got %q, want %q", program, got[program], settings)
		}
	}

	part := containerPart(report.ContainerSSH[0])
	if part.PostQuantum != hostreport.ReadyNo || !strings.HasPrefix(part.Why, "in 2 of the 3 images that have it, `KexAlgorithms` lists no") || len(part.InImages) != 3 {
		t.Errorf("the program in all three: %+v", part)
	}
}

// Only sshd and ssh, where a container has them, and only OpenSSH's.
func TestWhichProgramsInContainers(t *testing.T) {
	const top = imageStorage + "/a/diff"
	for path, want := range map[string]int{
		top + "/usr/bin/ssh": 1, top + "/usr/local/sbin/sshd": 1, top + "/usr/bin/ssh-add": 0,
		top + "/opt/tool/ssh": 0, "/usr/bin/ssh": 0,
	} {
		root, report := t.TempDir(), &hostreport.Report{}
		put(t, root, path, "OpenSSH_9.9p1")
		found(t, report, root, path)
		if len(report.ContainerSSH) != want {
			t.Errorf("%s: %+v", path, report.ContainerSSH)
		}
	}
	root, report := t.TempDir(), &hostreport.Report{}
	put(t, root, top+"/usr/bin/ssh", "#!/bin/sh\n")
	found(t, report, root, top+"/usr/bin/ssh")
	if len(report.ContainerSSH) != 0 {
		t.Errorf("a script: %+v", report.ContainerSSH)
	}
}

// The answers: by the setting, or by the version when there is none.
func TestContainerAnswers(t *testing.T) {
	yes, no, unknown := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyUnknown
	in := func(settings ...opensshreport.ContainerSetting) []opensshreport.ContainerSetting { return settings }
	pq, classical := opensshreport.ContainerSetting{KexSetting: "mlkem768x25519-sha256"}, opensshreport.ContainerSetting{KexSetting: "curve25519-sha256"}
	for name, c := range map[string]struct {
		version  string
		server   bool
		settings []opensshreport.ContainerSetting
		want     string
		why      string
	}{
		"default of a new one":   {"9.9", false, in(opensshreport.ContainerSetting{}), yes, "ssh's default"},
		"default of an old one":  {"8.9", true, in(opensshreport.ContainerSetting{}), no, "only from OpenSSH 9.0"},
		"set":                    {"9.9", true, in(classical), no, "`KexAlgorithms` lists no"},
		"differ":                 {"9.9", true, in(pq, classical), no, "in 1 of the 2 images that have it, "},
		"all the same":           {"9.9", true, in(pq, pq), yes, "`KexAlgorithms` allows mlkem768x25519-sha256"},
		"one could not be read":  {"9.9", true, in(pq, opensshreport.ContainerSetting{NotRead: "could not read x"}), unknown, "in 1 of the 2 images"},
		"a report without these": {"9.9", true, nil, unknown, "not read"},
	} {
		part := containerPart(opensshreport.InContainers{Server: c.server, Version: c.version, Settings: c.settings})
		if part.PostQuantum != c.want || !strings.HasPrefix(part.Why, c.why) && !strings.Contains(part.Why, c.why) {
			t.Errorf("%s: %s, %s", name, part.PostQuantum, part.Why)
		}
	}
}

// A running sshd is added when its settings are not its image's, and gives the
// answer for one that was installed in the container.
func TestRunningServers(t *testing.T) {
	const program = "/usr/sbin/sshd"
	layer := t.TempDir() + "/overlay2/a/diff"
	put(t, "/", layer+"/etc/ssh/sshd_config", classicalKex)
	image := opensshreport.ContainerSetting{Layers: []string{layer}, KexSetting: "curve25519-sha256", KexSetIn: "/etc/ssh/sshd_config"}
	for _, test := range []struct {
		name, config, runs string
		image              opensshreport.ContainerSetting
		ownFile            bool // the container's settings file is not the image's
		want               []string
	}{
		{"its image's", classicalKex, program, image, false, []string{" curve25519-sha256"}},
		{"another image's setting", classicalKex, program, image, true, []string{" curve25519-sha256", "container web curve25519-sha256"}},
		{"changed", hybridKex, program, image, true, []string{" curve25519-sha256", "container web mlkem768x25519-sha256,curve25519-sha256"}},
		{"installed there", hybridKex, program, opensshreport.ContainerSetting{Layers: image.Layers, NotRead: ownFilesUnread}, true, []string{" mlkem768x25519-sha256,curve25519-sha256"}},
		{"in a layer that nothing explains", hybridKex, program, opensshreport.ContainerSetting{Layers: image.Layers, NotRead: layerUnread}, true, []string{" mlkem768x25519-sha256,curve25519-sha256"}},
		{"no sshd", hybridKex, "/usr/sbin/nginx", image, false, []string{" curve25519-sha256"}},
	} {
		root := t.TempDir()
		put(t, root, program, "OpenSSH_9.9p1")
		put(t, root, "/etc/ssh/sshd_config", test.config)
		report := &hostreport.Report{ContainerSSH: []opensshreport.InContainers{{Path: image.Layers[0] + program, Server: true, Version: "9.9", Settings: []opensshreport.ContainerSetting{test.image}}}}
		addRunningServer(report, subject.StartedContainer{Name: "container web", Root: root,
			Result: processreport.Result{Processes: []processreport.Process{{Program: test.runs}}},
			Is: func(inside, path string) bool {
				return strings.HasSuffix(path, inside) && !(test.ownFile && inside != program)
			}}, nil)
		got := []string{}
		for _, p := range report.ContainerSSH {
			got = append(got, p.Container+" "+p.Settings[0].KexSetting+p.Settings[0].NotRead)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}

// The policy judges each program by its own part, also where two containers have it
// at the same path.
func TestPrimitivesOfContainers(t *testing.T) {
	report := &hostreport.Report{PQReadiness: &hostreport.PQReadiness{Parts: []hostreport.PQPart{
		{Protocol: "SSH", Path: "/usr/sbin/sshd", Item: "one", PostQuantum: hostreport.ReadyNo},
		{Protocol: "SSH", Path: "/usr/sbin/sshd", Item: "two", PostQuantum: hostreport.ReadyYes}}}}
	for item, want := range map[string]string{"one": catalogue.SSHServerNoPQ, "two": catalogue.SSHServerPQ} {
		if got := primitivesOfItem(report, "/usr/sbin/sshd", item, catalogue.SSHServerPQ, catalogue.SSHServerNoPQ); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %q", item, got)
		}
	}
	if got := primitivesOf(report, "/usr/sbin/sshd", "yes", "no"); got != nil {
		t.Errorf("the machine's own: %q", got)
	}
}

// What a running container has takes the place of what was read from its files: a
// setting may be mounted over them.
func TestRunningServerWithSettingsOfItsOwn(t *testing.T) {
	const program, layer = "/usr/sbin/sshd", "/x/overlay2/own/diff"
	root := t.TempDir()
	put(t, root, program, "OpenSSH_9.9p1")
	put(t, root, "/etc/ssh/sshd_config", hybridKex)
	classical := []opensshreport.ContainerSetting{{Layers: []string{}, KexSetting: "curve25519-sha256"}}
	for name, c := range map[string]struct {
		entry   opensshreport.InContainers
		changed map[string]int
	}{
		"its image's program": {opensshreport.InContainers{Path: program, Server: true, Container: "container web", Settings: classical}, map[string]int{layer: 0}},
		"its own program":     {opensshreport.InContainers{Path: layer + program, Server: true, Settings: classical}, nil},
	} {
		c.entry.Settings = slices.Clone(c.entry.Settings)
		report := &hostreport.Report{ContainerSSH: []opensshreport.InContainers{c.entry}}
		addRunningServer(report, subject.StartedContainer{Name: "container web", Root: root, Layer: layer,
			Result: processreport.Result{Processes: []processreport.Process{{Program: program}}},
			Is:     func(inside, path string) bool { return strings.HasSuffix(path, inside) }}, c.changed)
		if len(report.ContainerSSH) != 1 || !strings.HasPrefix(report.ContainerSSH[0].Settings[0].KexSetting, "mlkem768") {
			t.Errorf("%s: %+v", name, report.ContainerSSH)
		}
	}
}
