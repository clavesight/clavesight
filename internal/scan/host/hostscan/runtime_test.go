//go:build !windows

package hostscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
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
	processes := []running.Process{}
	for _, path := range []string{off, on, old, unused, "relative.cnf"} {
		processes = append(processes, running.Process{Program: "/usr/sbin/tool", OpenSSLConf: path})
	}
	readRunningConfigs(report, processes)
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

// A service wrapper is not in the Java it runs: the JVM it has loaded says
// which that is, so its options still reach the installation.
func TestJavaInstallationOfAWrapper(t *testing.T) {
	same := func(path string) string { return path }
	installations := []hostreport.Java{{Path: "/opt/jdk"}}
	for name, test := range map[string]struct {
		process running.Process
		want    string
	}{
		"its own java": {running.Process{Program: "/opt/jdk/bin/java"}, "/opt/jdk"},
		"a wrapper":    {running.Process{Program: "/opt/tomcat/bin/tomcat11", Files: []string{"/usr/lib/libc.so", "/opt/jdk/lib/server/libjvm.so"}}, "/opt/jdk"},
		"no JVM":       {running.Process{Program: "/usr/bin/tool", Files: []string{"/opt/jdk/lib/other.so"}}, ""},
	} {
		if got := javaInstallationOf(test.process, installations, same); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
