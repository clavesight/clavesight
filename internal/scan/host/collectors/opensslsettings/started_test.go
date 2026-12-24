//go:build !windows

package opensslsettings

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/opensslsettings"
)

// A file named by OPENSSL_CONF is judged by the settings OpenSSL applies to
// every connection, not by a section nothing leads to.
func TestRunningOpenSSLConfigs(t *testing.T) {
	folder := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	chain := "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"
	off := write("off.cnf", chain+"Groups = X25519:P-256\n")
	on := write("on.cnf", chain+"Groups = X25519MLKEM768:X25519\n")
	old := write("old.cnf", chain+"MaxProtocol = TLSv1.2\n")
	unused := write("unused.cnf", "[other]\nGroups = X25519\n")
	report := &hostreport.Report{}
	processes := []processreport.Process{}
	for _, path := range []string{off, on, old, unused, "relative.cnf"} {
		processes = append(processes, processreport.Process{Program: "/usr/sbin/tool", Settings: map[string]string{"OPENSSL_CONF": path}})
	}
	Collector{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: processes}})
	want := map[string]string{off: "allows no ML-KEM group", on: "", old: "switches TLS 1.3 off", unused: "", "relative.cnf": ""}
	for _, c := range report.RunningOpenSSLConfigs {
		got, found := opensslrules.Restricts(c.DefaultSettings)
		if found != (want[c.Path] != "") || !strings.Contains(got.Why, want[c.Path]) {
			t.Errorf("%s: %+v", c.Path, got)
		}
		if c.Read != (c.Path != "relative.cnf") {
			t.Errorf("%s: read %v", c.Path, c.Read)
		}
	}
}

// OPENSSL_CONF is asked of the programs that read it.
func TestStartSettings(t *testing.T) {
	setting := Collector{}.StartSettings()[0]
	for _, test := range []struct {
		program processreport.Program
		want    bool
	}{
		{processreport.Program{Name: "nginx", Files: []string{"/usr/lib64/libcrypto.so.3"}}, true},
		{processreport.Program{Name: "tool.exe", Files: []string{`C:\App\LibCrypto-3-x64.dll`}}, true},
		{processreport.Program{Name: "node"}, true},
		{processreport.Program{Name: "cat", Files: []string{"/usr/lib64/libc.so.6"}}, false},
	} {
		if got := setting.UsedBy(test.program); got != test.want {
			t.Errorf("%+v: %v", test.program, got)
		}
	}
	if got := setting.Value(processreport.Start{Variables: map[string]string{"OPENSSL_CONF": "my.cnf"}, Folder: "/srv"}); got != "/srv/my.cnf" {
		t.Errorf("a relative name: %q", got)
	}
}

// Node.js's own option for the file comes before OPENSSL_CONF, and is named.
func TestNodeConfig(t *testing.T) {
	settings := Collector{}.StartSettings()
	for value, want := range map[string]string{
		"--openssl-config=/a.cnf":                         "/a.cnf",
		"--openssl_config b.cnf --x":                      "/srv/b.cnf",
		"--openssl-config=/a.cnf --openssl-config=/c.cnf": "/c.cnf",
		"--openssl-config":                                "",
		"--openssl-shared-config":                         "",
		"--require /srv/secret.js":                        "",
	} {
		if got := settings[1].Value(processreport.Start{Variables: map[string]string{"NODE_OPTIONS": value}, Folder: "/srv"}); got != want {
			t.Errorf("%q: %q", value, got)
		}
	}
	report := &hostreport.Report{}
	Collector{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/bin/node", Settings: map[string]string{"OPENSSL_CONF": "/a.cnf", "--openssl-config": "/b.cnf"}},
		{Program: "/usr/bin/tool", Settings: map[string]string{"OPENSSL_CONF": "/b.cnf"}}}}})
	rows := opensslsettings.Subject{}.Rows(report, nil, nil).Extra
	if len(rows) != 2 || rows[0].Name != "OpenSSL configuration of tool" || !strings.HasPrefix(rows[0].Reason, "named by `OPENSSL_CONF`") ||
		rows[1].Name != "OpenSSL configuration of node" || !strings.HasPrefix(rows[1].Reason, "named by `--openssl-config`") {
		t.Errorf("rows: %+v", rows)
	}
}

// Programs in containers: the name is the container's, a link in it leads to a file
// of the container's and never to one of this machine's, and two containers with a
// file of the same name are told apart.
func TestRunningConfigsInContainers(t *testing.T) {
	chain := "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"
	top := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(top, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("web/srv/app.cnf", chain+"Groups = P-256\n")
	write("api/srv/app.cnf", chain+"Groups = X25519MLKEM768:P-256\n")
	write("outside.cnf", chain+"MaxProtocol = TLSv1.2\n")
	for link, target := range map[string]string{"link.cnf": "/srv/app.cnf", "out.cnf": filepath.Join(top, "outside.cnf"), "up.cnf": "../../outside.cnf"} {
		if err := os.Symlink(target, filepath.Join(top, "web/srv", link)); err != nil {
			t.Fatal(err)
		}
	}
	container := func(name string, files ...string) subject.StartedContainer {
		c := subject.StartedContainer{Name: "Docker container " + name, Root: filepath.Join(top, name)}
		for _, file := range files {
			c.Result.Processes = append(c.Result.Processes, processreport.Process{Program: "/usr/sbin/tool", Settings: map[string]string{"OPENSSL_CONF": file}})
		}
		return c
	}
	report := &hostreport.Report{}
	Collector{}.MarkStarted(report, subject.StartedPrograms{Containers: []subject.StartedContainer{
		container("web", "/srv/app.cnf", "/srv/app.cnf", "/srv/link.cnf", "/srv/out.cnf", "/srv/up.cnf", "app.cnf"), container("api", "/srv/app.cnf")}})
	got := []string{}
	for _, c := range report.RunningOpenSSLConfigs {
		state := "not read"
		if c.Read {
			state = strings.Join(c.DefaultSettings, "; ")
		}
		got = append(got, c.Container+" "+c.Path+": "+state)
	}
	want := []string{
		"Docker container web /srv/app.cnf: Groups = P-256",
		"Docker container web /srv/link.cnf: Groups = P-256",
		"Docker container web /srv/out.cnf: not read",
		"Docker container web /srv/up.cnf: not read",
		"Docker container web app.cnf: not read",
		"Docker container api /srv/app.cnf: Groups = X25519MLKEM768:P-256",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	report.CryptoPolicy = &cryptopolicyreport.Policy{}
	parts := opensslsettings.Subject{}.Stacks(report)
	if len(parts) != 2 || parts[0].What != "OpenSSL configuration of tool in Docker container web" || parts[0].Item != "Docker container web" {
		t.Errorf("parts: %+v", parts)
	}
	for _, row := range (opensslsettings.Subject{}).Rows(report, nil, nil).Extra {
		if !strings.Contains(row.Name, " in Docker container ") || strings.Contains(row.Reason, "crypto policy") {
			t.Errorf("row: %+v", row)
		}
	}
	if properties := (opensslsettings.Subject{}).MachineProperties(report); !strings.Contains(properties[0].Value, "used by tool in Docker container web; `Groups = P-256`") {
		t.Errorf("CBOM: %q", properties[0].Value)
	}
}

// TestWhoUsesWhichFile: each file is listed once, in order, with each program
// that uses it once.
func TestWhoUsesWhichFile(t *testing.T) {
	folder := t.TempDir()
	a, b := filepath.Join(folder, "a.cnf"), filepath.Join(folder, "b.cnf")
	if err := os.WriteFile(a, []byte("x = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	process := func(program, path string) processreport.Process {
		return processreport.Process{Program: "/bin/" + program, Settings: map[string]string{opensslsettings.ConfigVariable: path}}
	}
	report := &hostreport.Report{}
	started := subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{
		process("z", b), process("z", a), process("c", a), process("z", a), {Program: "/bin/none"},
	}}}
	if got := (Collector{}).MarkStarted(report, started); got != nil {
		t.Errorf("with no settings of OpenSSL's own: %q", got)
	}
	files := [][]string{}
	for _, c := range report.RunningOpenSSLConfigs {
		files = append(files, append([]string{c.Path}, c.Programs...))
		if c.Read != (c.Path == a) { // b is not there
			t.Errorf("%s: read %v", c.Path, c.Read)
		}
	}
	if want := [][]string{{a, "c", "z"}, {b, "z"}}; !reflect.DeepEqual(files, want) {
		t.Errorf("got %q, want %q", files, want)
	}
	report.OpenSSLConfigs = []opensslreport.Config{{}}
	if got := (Collector{}).MarkStarted(report, started); len(got) != 1 {
		t.Errorf("with settings of OpenSSL's own: %q", got)
	}
	if uses := (Collector{}).StartSettings()[0].UsedBy; !uses(processreport.Program{Name: "node.exe"}) {
		t.Error("Node.js on Windows has OpenSSL built in")
	}
}
