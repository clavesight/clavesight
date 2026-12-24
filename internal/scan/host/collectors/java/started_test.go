package java

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/java"
)

func TestStartSettings(t *testing.T) {
	cases := []struct {
		name      string
		values    map[string]string
		arguments []string
		groups    string
		client    string // TLS versions
		server    string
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
		// The rest as Java 27 took them.
		{name: "quotes inside an option", values: map[string]string{"JAVA_TOOL_OPTIONS": `-Da='b c'  -Djdk.tls.namedGroups="x25519, X25519MLKEM768"`}, groups: "x25519, X25519MLKEM768"},
		{name: "JDK_JAVA_OPTIONS beats JAVA_TOOL_OPTIONS", values: map[string]string{"JAVA_TOOL_OPTIONS": "-Djdk.tls.namedGroups=a", "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=b"}, groups: "b"},
		{name: "the last of two", arguments: []string{"java", "-Djdk.tls.namedGroups=a", "-Djdk.tls.namedGroups=b", "Main"}, groups: "b"},
		{name: "unset again", arguments: []string{"java", "-Djdk.tls.namedGroups=a", "-Djdk.tls.namedGroups", "Main"}},
		{name: "another property", arguments: []string{"java", "-Djdk.tls.namedGroupsX=a", "Main"}},
		{name: "after a file of options", arguments: []string{"java", "@options", "-Djdk.tls.namedGroups=a", "Main"}, groups: "a"},
		{name: "a file's URL", arguments: []string{"java", "-Djava.security.properties=file:///etc/my%20security", "Main"}, file: "/etc/my security"},
		{name: "a replacing URL", arguments: []string{"java", "-Djava.security.properties==file:/etc/s", "Main"}, file: "/etc/s", replaces: true},
		{name: "TLS versions", values: map[string]string{"JAVA_TOOL_OPTIONS": "-Djdk.tls.server.protocols=TLSv1.3"},
			arguments: []string{"java", "-Djdk.tls.client.protocols=TLSv1.2,TLSv1.1", "Main"}, client: "TLSv1.2,TLSv1.1", server: "TLSv1.3"},
		{name: "a replacing nothing", arguments: []string{"java", "-Djava.security.properties==", "Main"}},
	}
	for _, c := range cases {
		file := c.file
		if c.replaces {
			file = replacesMark + file
		}
		got := map[string]string{}
		for _, setting := range (Installations{}).StartSettings() {
			got[setting.Name] = setting.Value(processreport.Start{Variables: c.values, Arguments: c.arguments, Folder: "/srv"})
		}
		want := map[string]string{javareport.NamedGroupsProperty: c.groups, javareport.ClientProtocolsProperty: c.client, javareport.ServerProtocolsProperty: c.server, securityFileProperty: file}
		if !maps.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", c.name, got, want)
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
		Settings: map[string]string{javareport.NamedGroupsProperty: "x25519", securityFileProperty: "=relative"}}
	started := subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{process, process}}, Same: func(path string) string { return path }}
	told := Installations{}.MarkStarted(report, started)
	if runs := report.Java[0].Running; len(runs) != 1 || runs[0].Program != "payroll" || runs[0].NamedGroups != "x25519" || runs[0].SecurityFile != "relative" || !runs[0].SecurityReplaces {
		t.Errorf("runs: %+v", runs)
	}
	if programs := report.Running.JavaPrograms; len(programs) != 1 || programs[0].Processes != 2 || programs[0].Installation != native("/opt/jdk") {
		t.Errorf("programs: %+v", programs)
	}
	if len(told) != 1 {
		t.Errorf("a machine with Java should be told what may be missed: %v", told)
	}
	if told := (Installations{}).MarkStarted(&hostreport.Report{}, subject.StartedPrograms{}); len(told) != 0 {
		t.Errorf("no Java, and no list of programs: %v", told)
	}
}

func TestSplitOptions(t *testing.T) {
	for text, want := range map[string][]string{
		"": {}, "  a\t b\n": {"a", "b"}, `"a b" c`: {"a b", "c"}, `a"b c"'d "e'`: {`ab cd "e`}, `''`: {""}, `"open end`: {"open end"},
	} {
		if got := splitOptions(text); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

func TestFileOfURL(t *testing.T) {
	for name, want := range map[string]string{
		"plain": "plain", "/a%20b": "/a%20b", "file:/a%20b": "/a b", "file:rel": "rel", "file:///a": "/a", "file:100%": "100%",
		"file:///C:/a": "C:/a", "file:/C:/a": "C:/a", "file:C:/a": "C:/a", "file:/": "/", "file:": "",
		"file://server/share": "//server/share",
	} {
		if got := fileOfURL(name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}

// Programs are told apart by name, path and Java, and those with nothing to
// say are left out. An option reaches only the Java its program runs on.
func TestMarkStartedApart(t *testing.T) {
	native := filepath.FromSlash
	report := &hostreport.Report{Java: []javareport.Installation{{Path: native("/opt/a")}, {Path: native("/opt/ab")}}, Running: &hostreport.RunningPrograms{}}
	on := func(folder, name, path string, settings map[string]string, ports ...int) processreport.Process {
		return processreport.Process{Program: native(folder + "/bin/java"), JavaName: name, JavaPath: path, JavaNameFrom: "jar", Ports: ports, Settings: settings}
	}
	groups := map[string]string{javareport.NamedGroupsProperty: "x25519"}
	processes := []processreport.Process{
		on("/opt/a", "pay", "/a.jar", nil, 9, 8), on("/opt/a", "pay", "/a.jar", nil, 8, 7), on("/opt/a", "pay", "/b.jar", nil),
		on("/opt/ab", "pay", "/a.jar", nil), on("/opt/a", "bill", "/a.jar", nil),
		on("/opt/ab", "", "", groups), // no name, but an option
		on("/opt/ab", "", "", nil),    // nothing to say
		on("/opt/a", "", "", map[string]string{securityFileProperty: "/etc/s"}), // a file alone
		on("/opt/a", "", "", map[string]string{javareport.ClientProtocolsProperty: "TLSv1.2"}),
		on("/opt/a", "", "", map[string]string{javareport.ServerProtocolsProperty: "TLSv1.3"}),
	}
	Installations{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: processes}, Same: func(path string) string { return path }})
	programs := report.Running.JavaPrograms
	if len(programs) != 4 || programs[0].Processes != 2 || !slices.Equal(programs[0].Ports, []int{7, 8, 9}) || programs[0].NameFrom != "jar" ||
		programs[1].Path != "/b.jar" || programs[2].Installation != native("/opt/ab") || programs[3].Name != "bill" {
		t.Errorf("programs: %+v", programs)
	}
	if a := report.Java[0].Running; len(a) != 3 || a[0].SecurityFile != "/etc/s" || a[0].SecurityReplaces || a[0].NamedGroups != "" ||
		a[1].ClientProtocols != "TLSv1.2" || a[1].ServerProtocols != "" || a[2].ServerProtocols != "TLSv1.3" || a[2].ClientProtocols != "" {
		t.Errorf("runs of the first: %+v", a)
	}
	if ab := report.Java[1].Running; len(ab) != 1 || ab[0].NamedGroups != "x25519" || ab[0].Program == "" {
		t.Errorf("runs of the second: %+v", ab)
	}
}

// What each option does to the answer for the installation, and the same options twice
// are recorded once.
func TestRunningSettings(t *testing.T) {
	folder := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := write("java.security", "security.overridePropertiesFile=true\njdk.tls.disabledAlgorithms=SSLv3, TLSv1\n")
	refusing := write("refusing", "jdk.tls.disabledAlgorithms=X25519MLKEM768\n")
	installation := func() javareport.Installation {
		return javareport.Installation{Path: folder, SettingsFiles: []string{base}, Version: "27.0.1",
			TLSDisabledAlgorithms: []string{"SSLv3", "TLSv1"}}
	}
	cases := []struct {
		name string
		run  runSettings
		off  bool
		tls1 string
	}{
		{"groups without ML-KEM", runSettings{Program: "app", NamedGroups: "x25519,secp256r1"}, true, java.Disabled},
		{"groups with it", runSettings{Program: "app", NamedGroups: "X25519MLKEM768,x25519"}, false, java.Disabled},
		{"a client without TLS 1.3", runSettings{Program: "app", ClientProtocols: "TLSv1.2"}, true, java.Disabled},
		{"a server without TLS 1.3", runSettings{Program: "app", ServerProtocols: "TLSv1.2,TLSv1.1"}, true, java.Disabled},
		{"both with TLS 1.3", runSettings{Program: "app", ClientProtocols: "TLSv1.3", ServerProtocols: "TLSv1.2, TLSv1.3"}, false, java.Disabled},
		{"a file refusing it", runSettings{Program: "app", SecurityFile: refusing}, true, java.Allowed},
		{"a replacing file", runSettings{Program: "app", SecurityFile: write("empty", ""), SecurityReplaces: true}, false, java.Allowed},
		{"an added empty file", runSettings{Program: "app", SecurityFile: write("empty2", "")}, false, java.Disabled},
	}
	for _, c := range cases {
		j := installation()
		markRunning(&j, []runSettings{c.run, c.run}, nil, false)
		if len(j.Running) != 1 {
			t.Errorf("%s: %d runs recorded, not one", c.name, len(j.Running))
		}
		j = answered(j)
		if off := !slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM); off != c.off {
			t.Errorf("%s: off %v (%v)", c.name, off, j.RunningSettings)
		}
		// A file that replaces or changes the list can allow TLS 1.0 again.
		if got := statuses(j.Checks)["TLS 1.0"]; got != c.tls1 {
			t.Errorf("%s: TLS 1.0 %s, want %s", c.name, got, c.tls1)
		}
	}
}
