//go:build !windows

package java

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/subject"
)

const javaLayer = "/var/lib/docker/overlay2/abc/diff"

// The options of Java programs in containers reach the Java of the image they run,
// with the container's name, and one that cannot be matched is noted.
func TestContainerOptions(t *testing.T) {
	groups := map[string]string{javareport.NamedGroupsProperty: "x25519"}
	process := func(program string, settings map[string]string, files ...string) processreport.Process {
		return processreport.Process{Program: program, JavaName: "shop", Settings: settings, Files: files}
	}
	for _, test := range []struct {
		name    string
		process processreport.Process
		same    bool
		runs    []string
		notes   int
	}{
		{"options", process("/opt/jdk/bin/java", groups), true, []string{"shop in Docker container web"}, 0},
		{"no options", process("/opt/jdk/bin/java", nil), true, nil, 0},
		{"a launcher that loads Java", process("/usr/bin/jsvc", groups, "/lib/libc.so.6", "/opt/jdk/lib/server/libjvm.so"), true, []string{"shop in Docker container web"}, 0},
		{"another file of that name", process("/opt/jdk/bin/java", groups), false, nil, 1},
		{"another Java", process("/opt/jdk2/bin/java", groups), true, nil, 0},
	} {
		// The machine has a Java at the same path as the container's.
		report := &hostreport.Report{Java: []javareport.Installation{{Path: "/opt/jdk"}, {Path: javaLayer + "/opt/jdk"}}}
		Installations{}.MarkStarted(report, subject.StartedPrograms{Same: func(path string) string { return path },
			Containers: []subject.StartedContainer{{Name: "Docker container web", Root: "/none", Result: processreport.Result{Processes: []processreport.Process{test.process}},
				Is: func(program, path string) bool { return test.same && path == javaLayer+program }}}})
		var got []string
		for _, run := range report.Java[1].Running {
			got = append(got, run.Program+" in "+run.Container)
		}
		if !slices.Equal(got, test.runs) || len(report.Notes) != test.notes || len(report.Java[0].Running) != 0 {
			t.Errorf("%s: runs %q, notes %q, the machine's own %v", test.name, got, report.Notes, report.Java[0].Running)
		}
	}
}

// A security file is read in the container, with links followed there, on top of
// the java.security that the container has.
func TestContainerSecurityFile(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("opt/jdk/conf/security/java.security", "security.overridePropertiesFile=true\njdk.certpath.disabledAlgorithms=MD5\n")
	write("etc/real.security", "jdk.tls.disabledAlgorithms=X25519MLKEM768\n")
	if err := os.Symlink("/etc/real.security", filepath.Join(root, "etc/shop.security")); err != nil {
		t.Fatal(err)
	}
	for file, status := range map[string]string{"/etc/shop.security": javareport.SecurityRead, "/etc/none": javareport.SecurityNotRead} {
		j := javareport.Installation{Path: javaLayer + "/opt/jdk", Version: "27", HybridGroupInFiles: scalar.Yes, HybridGroupByDefault: scalar.Yes,
			SettingsFiles: []string{javaLayer + "/opt/jdk/conf/security/java.security"}}
		markRunning(&j, []runSettings{{Program: "shop", Container: "Docker container web", SecurityFile: file}}, map[string]string{"Docker container web": root}, false)
		if len(j.Running) != 1 || j.Running[0].SecurityStatus != status {
			t.Fatalf("%s: %+v", file, j.Running)
		}
		if status != javareport.SecurityRead {
			continue
		}
		if run := j.Running[0]; !slices.Contains(run.TLSDisabledAlgorithms, "X25519MLKEM768") || !slices.Contains(run.CertPathDisabledAlgorithms, "MD5") {
			t.Errorf("settings: %+v", run)
		}
		if j = answered(j); slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM) || !strings.HasPrefix(j.CapabilitiesNote, "shop in Docker container web is run with /etc/shop.security, which refuses") {
			t.Errorf("answer: %q %q", j.Capabilities, j.CapabilitiesNote)
		}
	}
}
