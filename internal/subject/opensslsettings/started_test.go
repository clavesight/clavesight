//go:build !windows

package opensslsettings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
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
	Subject{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: processes}})
	want := map[string]string{off: "allows no ML-KEM group", on: "", old: "switches TLS 1.3 off", unused: "", "relative.cnf": ""}
	for _, c := range report.RunningOpenSSLConfigs {
		got, found := sysconfig.Restricts(c.DefaultSettings)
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
	setting := Subject{}.StartSettings()[0]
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
