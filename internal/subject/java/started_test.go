package java

import (
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
)

func TestStartSettings(t *testing.T) {
	cases := []struct {
		name      string
		values    map[string]string
		arguments []string
		groups    string
		file      string
		replaces  bool
	}{
		{name: "command line", arguments: []string{"java", "-Djdk.tls.namedGroups=x25519", "Main"}, groups: "x25519"},
		{name: "the program's own arguments", arguments: []string{"java", "-jar", "a.jar", "-Djdk.tls.namedGroups=x25519"}},
		{name: "after a class path", arguments: []string{"java", "-cp", "lib", "-Djdk.tls.namedGroups=x25519", "Main"}, groups: "x25519"},
		{name: "the command line beats JAVA_TOOL_OPTIONS", values: map[string]string{"JAVA_TOOL_OPTIONS": "-Djdk.tls.namedGroups=a"},
			arguments: []string{"java", "-Djdk.tls.namedGroups=b", "Main"}, groups: "b"},
		{name: "_JAVA_OPTIONS beats all", values: map[string]string{"_JAVA_OPTIONS": `"-Djdk.tls.namedGroups=c"`},
			arguments: []string{"java", "-Djdk.tls.namedGroups=b", "Main"}, groups: "c"},
		{name: "a security file", values: map[string]string{"JDK_JAVA_OPTIONS": "-Djava.security.properties=my.security -Djavax.net.ssl.keyStorePassword=hunter2"},
			file: "/srv/my.security"},
		{name: "a replacing one", arguments: []string{"java", "-Djava.security.properties==/etc/s", "Main"}, file: "/etc/s", replaces: true},
	}
	for _, c := range cases {
		file := c.file
		if c.replaces {
			file = replacesMark + file
		}
		got := []string{}
		for _, setting := range (InstallationFinder{}).StartSettings() {
			got = append(got, setting.Value(processreport.Start{Variables: c.values, Arguments: c.arguments, Folder: "/srv"}))
		}
		if len(got) != 2 || got[0] != c.groups || got[1] != file {
			t.Errorf("%s: got %q", c.name, got)
		}
	}
}

// A service wrapper is not in the Java it runs: the JVM it has loaded says
// which that is, so its options still reach the installation.
func TestInstallationOfAWrapper(t *testing.T) {
	same := func(path string) string { return path }
	native := filepath.FromSlash // paths as this system writes them
	installations := []javareport.Installation{{Path: native("/opt/jdk")}}
	for name, test := range map[string]struct {
		process processreport.Process
		want    string
	}{
		"its own java": {processreport.Process{Program: native("/opt/jdk/bin/java")}, native("/opt/jdk")},
		"a wrapper":    {processreport.Process{Program: native("/opt/tomcat/bin/tomcat11"), Files: []string{native("/usr/lib/libc.so"), native("/opt/jdk/lib/server/libjvm.so")}}, native("/opt/jdk")},
		"no JVM":       {processreport.Process{Program: native("/usr/bin/tool"), Files: []string{native("/opt/jdk/lib/other.so")}}, ""},
	} {
		if got := installationOfProcess(test.process, installations, same); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// The running programs are listed, and their options recorded on the
// installation they run on.
func TestMarkStarted(t *testing.T) {
	native := filepath.FromSlash // paths as this system writes them
	report := &hostreport.Report{Java: []javareport.Installation{{Path: native("/opt/jdk")}}, Running: &hostreport.RunningPrograms{}}
	process := processreport.Process{Program: native("/opt/jdk/bin/java"), JavaName: "payroll", Ports: []int{8443},
		Settings: map[string]string{namedGroupsProperty: "x25519", securityFileProperty: "=relative"}}
	started := subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{process, process}}, Same: func(path string) string { return path }}
	told := InstallationFinder{}.MarkStarted(report, started)
	if runs := report.Java[0].Running; len(runs) != 1 || runs[0].Program != "payroll" || runs[0].NamedGroups != "x25519" || runs[0].SecurityFile != "relative" || !runs[0].SecurityReplaces {
		t.Errorf("runs: %+v", runs)
	}
	if programs := report.Running.JavaPrograms; len(programs) != 1 || programs[0].Processes != 2 || programs[0].Installation != native("/opt/jdk") {
		t.Errorf("programs: %+v", programs)
	}
	if len(told) != 1 {
		t.Errorf("a machine with Java should be told what may be missed: %v", told)
	}
	if told := (InstallationFinder{}).MarkStarted(&hostreport.Report{}, subject.StartedPrograms{}); len(told) != 0 {
		t.Errorf("no Java, and no list of programs: %v", told)
	}
}
