//go:build !windows

package opensslsettings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/opensslsettings"
)

// Each case was tried with a real Node.js, but for the one that cannot be read.
func TestWhichPartNodeReads(t *testing.T) {
	const usual, node = "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nGroups = P-256\n",
		"nodejs_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nGroups = P-256\n"
	const own, redHat = "x\x00openssl_conf\x00nodejs_conf\x00", "x\x00openssl_conf\x00 nodejs_conf_not"
	for name, test := range map[string]struct {
		program, library, config string // library is "" for a Node.js in one file
		shared, restricts        bool
	}{
		"its own build, usual part":    {program: own, config: usual},
		"its own build, its part":      {program: own, config: node, restricts: true},
		"its own build told to share":  {program: own, config: usual, shared: true, restricts: true},
		"Red Hat's, usual part":        {program: "x", library: redHat, config: usual, restricts: true},
		"Red Hat's, Node.js's part":    {program: "x", library: redHat, config: node},
		"Ubuntu's library, usual part": {program: "x", library: own, config: usual},
		"cannot be read":               {config: usual, restricts: true},
	} {
		root := t.TempDir()
		write := func(name, text string) {
			if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("my.cnf", test.config)
		process := processreport.Process{Program: "/node", Settings: map[string]string{opensslsettings.ConfigVariable: "/my.cnf"}}
		if test.program != "" {
			write("node", test.program)
		}
		if test.library != "" {
			write("libnode.so.127", test.library)
			process.Files = []string{"/libnode.so.127"}
		}
		if test.shared {
			process.Settings[sharedOption] = sharedOption
		}
		report := &hostreport.Report{}
		Collector{}.MarkStarted(report, subject.StartedPrograms{Containers: []subject.StartedContainer{
			{Name: "Docker container web", Root: root, Result: processreport.Result{Processes: []processreport.Process{process}}}}})
		if got := len(opensslsettings.Subject{}.Stacks(report)) == 1; got != test.restricts {
			t.Errorf("%s: %+v", name, report.RunningOpenSSLConfigs)
		}
	}
}

// Two programs with the same file can read different parts of it, and the report says
// why settings in it do nothing.
func TestNodeBesideAnother(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{"node": "\x00nodejs_conf\x00",
		"my.cnf": "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nGroups = P-256\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	settings := map[string]string{opensslsettings.ConfigVariable: "/my.cnf"}
	report := &hostreport.Report{}
	addConfigs(report, "Docker container web", root, []processreport.Process{{Program: "/node", Settings: settings}, {Program: "/tool", Settings: settings}})
	parts, rows := opensslsettings.Subject{}.Stacks(report), opensslsettings.Subject{}.Rows(report, nil, nil).Extra
	if len(parts) != 1 || !strings.Contains(parts[0].What, "of tool in") || len(rows) != 1 || !strings.Contains(rows[0].Name, "of node in") ||
		!strings.Contains(rows[0].Reason, "only the part that `nodejs_conf` names") {
		t.Errorf("parts %+v\nrows %+v", parts, rows)
	}
}
