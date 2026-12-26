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
)

// The settings about where short names start.
func TestIncludeSettings(t *testing.T) {
	for _, test := range []struct {
		variables       map[string]string
		folder, include string
	}{
		{map[string]string{}, "", ""}, // the folder of a program without OPENSSL_CONF is not kept
		{map[string]string{"OPENSSL_CONF": "/a"}, "/srv", ""},
		{map[string]string{"OPENSSL_CONF_INCLUDE": "/i"}, "", "/i"},
		{map[string]string{"OPENSSL_CONF_INCLUDE": "i"}, "", "/srv/i"},
		{map[string]string{"OPENSSL_CONF_INCLUDE": ""}, "", "/"},
	} {
		got := map[string]string{}
		for _, setting := range (Collector{}).StartSettings() {
			got[setting.Name] = setting.Value(processreport.Start{Variables: test.variables, Folder: "/srv"})
		}
		if got[startFolder] != test.folder || got["OPENSSL_CONF_INCLUDE"] != test.include {
			t.Errorf("%v: %q", test.variables, got)
		}
	}
}

// Programs with one file can read different ones by it.
func TestRunningIncludes(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	files(t, root, map[string]string{
		"main.cnf": chain + ".include more.cnf\n", "full.cnf": chain + "Groups = X448\n",
		"weak/more.cnf": "Groups = X25519\n", "good/more.cnf": "Groups = X25519MLKEM768\n",
	})
	started := func(program, file, folder, include string) processreport.Process {
		return processreport.Process{Program: "/bin/" + program, Settings: map[string]string{"OPENSSL_CONF": root + "/" + file, startFolder: folder, "OPENSSL_CONF_INCLUDE": include}}
	}
	report := &hostreport.Report{}
	addConfigs(report, "", "/", []processreport.Process{
		started("a", "main.cnf", root+"/weak", ""), started("b", "main.cnf", root+"/weak", root+"/good"), started("c", "main.cnf", "/", root+"/weak"),
		started("d", "full.cnf", root+"/weak", ""), started("e", "full.cnf", "/", root+"/good"), // it makes no difference to these
		started("f", "main.cnf", root+"/none", ""),
	})
	got := []string{}
	for _, c := range report.RunningOpenSSLConfigs {
		got = append(got, strings.Join(c.Programs, "+")+" "+filepath.Base(c.Path)+" "+strings.Join(c.DefaultSettings, ";"))
	}
	slices.Sort(got)
	want := []string{"a+c main.cnf Groups = X25519", "b main.cnf Groups = X25519MLKEM768", "d+e full.cnf Groups = X448", "f main.cnf "}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "`more.cnf`") {
		t.Errorf("problems: %q", report.Problems)
	}
}

// OPENSSL_CONF_INCLUDE counts for OpenSSL's usual file too, on the machine and in a container.
func TestUsualFileIncludes(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	files(t, root, map[string]string{
		"lib/libcrypto.so.3": "\x7fELF OpenSSL 3.5.9 9 Dec 2026\x00OPENSSLDIR: \"" + root + "/ssl\"\x00", "weak/more.cnf": "Groups = X25519\n",
		"ssl/openssl.cnf": chain + ".include more.cnf\n",
	})
	process := processreport.Process{Program: "/bin/web", Files: []string{root + "/lib/libssl.so.3", root + "/lib/libcrypto.so.3"}, Settings: map[string]string{"OPENSSL_CONF_INCLUDE": root + "/weak"}}
	without := processreport.Process{Program: "/bin/other", Files: process.Files}
	elsewhere := processreport.Process{Program: "/bin/none", Files: process.Files, Settings: map[string]string{"OPENSSL_CONF_INCLUDE": root + "/none"}}
	report := &hostreport.Report{OpenSSLConfigs: []opensslreport.Config{{Path: root + "/ssl/openssl.cnf"}}}
	addConfigs(report, "", "/", []processreport.Process{process, without, elsewhere})
	if got := report.RunningOpenSSLConfigs; len(got) != 1 || !slices.Equal(got[0].Programs, []string{"web"}) || got[0].NamedBy != "OPENSSL_CONF_INCLUDE" ||
		got[0].Path != root+"/ssl/openssl.cnf" || !slices.Equal(got[0].DefaultSettings, []string{"Groups = X25519"}) {
		t.Errorf("the machine's: %+v", got)
	}

	inside := t.TempDir()
	files(t, inside, map[string]string{"lib/libcrypto.so.3": "\x7fELF OpenSSL 3.5.9 9 Dec 2026\x00OPENSSLDIR: \"/ssl\"\x00", "weak/more.cnf": "Groups = X25519\n", "ssl/openssl.cnf": chain + ".include more.cnf\n"})
	process.Files, process.Settings = []string{"/lib/libssl.so.3", "/lib/libcrypto.so.3"}, map[string]string{"OPENSSL_CONF_INCLUDE": "/weak"}
	container := subject.StartedContainer{Name: "web", Root: inside, Is: func(string, string) bool { return false }, Result: processreport.Result{Processes: []processreport.Process{process}}}
	report = &hostreport.Report{}
	addConfigs(report, container.Name, container.Root, container.Result.Processes)
	addOwnConfigs(report, container)
	if got := found(report); len(got) != 1 || !strings.Contains(got[0], "/weak/more.cnf") {
		t.Errorf("a container's: %q", got)
	}
}

// An image can set the variable, or start its programs in the folder with the file.
func TestImageIncludesFrom(t *testing.T) {
	const storage = "/var/lib/containers/storage/overlay"
	const layer = storage + "/base/diff"
	for name, test := range map[string]struct{ config, want string }{
		"the variable": {`{"Env":["OPENSSL_CONF_INCLUDE=/weak"]}`, layer + "/weak/more.cnf"},
		"its folder":   {`{"WorkingDir":"/weak"}`, layer + "/weak/more.cnf"},
		"neither":      {`{}`, ""},
	} {
		root := t.TempDir()
		files(t, root, map[string]string{
			storage + "-layers/layers.json": `[{"id":"base"}]`,
			storage + "-images/images.json": `[{"id":"1","names":["a:1"],"layer":"base"}]`,
			storage + "-images/1/=" + base64.StdEncoding.EncodeToString([]byte("sha256:1")): `{"config":` + test.config + `}`,
			layer + "/etc/ssl/openssl.cnf": chain + ".include more.cnf\n", layer + "/weak/more.cnf": "Groups = X25519\n",
		})
		report := &hostreport.Report{Libraries: []softwarereport.Library{{Name: "OpenSSL", Path: layer + "/usr/lib/libcrypto.so.3", ConfigFolder: "/etc/ssl"}}}
		Collector{}.Collect(report, root, nil)
		got := ""
		for _, c := range report.ContainerOpenSSLConfigs {
			got += c.Path
		}
		if got != test.want || (len(report.Problems) > 0) != (test.want == "") {
			t.Errorf("%s: %q, problems %q", name, got, report.Problems)
		}
	}
}
