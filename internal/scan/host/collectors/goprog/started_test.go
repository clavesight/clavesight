package goprog

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/subject/goprog"

	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestRunningGODEBUG: a Go program is judged by the GODEBUG settings its
// running copies have, found by their program's path; a program that is not
// running, or that has no setting, is as its file says.
func TestRunningGODEBUG(t *testing.T) {
	built := func(path string) goreport.Program {
		return goreport.Program{Path: path, GoVersion: "go1.25.3", UsesTLS: true, DefaultGODEBUG: "tlsmlkem=0"}
	}
	report := &hostreport.Report{GoPrograms: []goreport.Program{built("/usr/bin/on"), built("/usr/bin/plain"), built("/usr/bin/stopped")}}
	Collector{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/bin/on", Settings: map[string]string{"GODEBUG": "tlsmlkem=1"}},
		{Program: "/usr/bin/plain"},
		{Program: "/usr/bin/other", Settings: map[string]string{"GODEBUG": "tlsmlkem=1"}},
	}}, Same: func(path string) string { return path }})
	goprog.Finder{}.AnswerEntries(report)
	if got := report.GoPrograms[0].Primitives; got[0] != "Go-TLS-ML-KEM" || report.GoPrograms[0].RunningGODEBUG[0] != "tlsmlkem=1" {
		t.Errorf("the program run with a setting: %v %v", got, report.GoPrograms[0].RunningGODEBUG)
	}
	for _, g := range report.GoPrograms[1:] {
		if g.Primitives[0] != "Go-TLS-no-post-quantum" || len(g.RunningGODEBUG) != 0 {
			t.Errorf("%s changed: %v %v", g.Path, g.Primitives, g.RunningGODEBUG)
		}
	}
}

// TestGoUnchecked: a Go program that uses TLS says why a running copy's
// GODEBUG may have been missed, and says nothing when every copy was seen.
func TestGoUnchecked(t *testing.T) {
	all := &processreport.Result{}
	unreadable := &processreport.Result{Processes: []processreport.Process{{Program: "/usr/bin/tool", EnvironmentUnread: true}}}
	cases := []struct {
		name   string
		result *processreport.Result
		goos   string
		root   scalar.Tri
		path   string
		want   string
	}{
		{"everything seen", all, "linux", scalar.Yes, "/usr/bin/tool", ""},
		{"not root", all, "linux", scalar.No, "/usr/bin/tool", goreport.UncheckedRights},
		{"hidden processes", &processreport.Result{Hidden: 1}, "linux", scalar.Yes, "/usr/bin/tool", goreport.UncheckedUnread},
		{"refused by name", &processreport.Result{Protected: 1, Refused: []string{"Tool"}}, "windows", scalar.Yes, "/usr/bin/tool", goreport.UncheckedUnread},
		{"another program refused", &processreport.Result{Protected: 1, Refused: []string{"lsass.exe"}}, "windows", scalar.Yes, "/usr/bin/tool", ""},
		{"environment unread", unreadable, "linux", scalar.Yes, "/usr/bin/tool", goreport.UncheckedUnread},
		{"no process list", nil, "linux", scalar.Yes, "/usr/bin/tool", goreport.UncheckedNoList},
		{"not administrator", all, "windows", scalar.No, "/usr/bin/tool", goreport.UncheckedRights},
		{"FreeBSD, everything seen", all, "freebsd", scalar.Yes, "/usr/bin/tool", ""},
		{"another system", all, "darwin", scalar.Yes, "/usr/bin/tool", goreport.UncheckedSystem},
	}
	for _, c := range cases {
		report := &hostreport.Report{GoPrograms: []goreport.Program{
			{Path: c.path, UsesTLS: true}, {Path: "/usr/bin/no-tls"},
		}}
		report.Machine.Administrator = c.root
		Collector{}.MarkStarted(report, subject.StartedPrograms{Result: c.result, System: c.goos, Same: func(path string) string { return path }})
		if got := report.GoPrograms[0].RunningUnchecked; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if got := report.GoPrograms[1].RunningUnchecked; got != "" {
			t.Errorf("%s: a program without TLS: %q", c.name, got)
		}
	}
}

// Whatever else is written in GODEBUG is not kept: nothing but settings can
// reach a report.
func TestCleanGODEBUG(t *testing.T) {
	for value, want := range map[string]string{
		"tlsmlkem=0,tls10server=1":                             "tlsmlkem=0,tls10server=1",
		"tlsmlkem=1,token=abc def,<b>x</b>,=,a=b c,x509sha1=1": "tlsmlkem=1,x509sha1=1",
		"hunter2": "", "": "",
	} {
		if got := cleanGODEBUG(value); got != want {
			t.Errorf("%q: got %q, want %q", value, got, want)
		}
	}
}

func FuzzCleanGODEBUG(f *testing.F) {
	f.Add("tlsmlkem=1")
	f.Add(strings.Repeat("a=1,", 500))
	f.Fuzz(func(t *testing.T, value string) {
		got := cleanGODEBUG(value)
		if len(got) > maxGODEBUG {
			t.Errorf("%d bytes kept", len(got))
		}
		for _, item := range strings.Split(got, ",") {
			if got != "" && !godebugSetting.MatchString(item) {
				t.Errorf("kept %q", item)
			}
		}
	})
}

// GOLANG_FIPS, as each value was seen to work (fipsEffect), on machines in FIPS
// mode and not. Two copies run in different ways get the weaker answer.
func TestRunningFIPS(t *testing.T) {
	setting := Collector{}.StartSettings()[1]
	effect := func(value string) string {
		variables := map[string]string{}
		if value != "unset" {
			variables[fipsVariable] = value
		}
		return setting.Value(processreport.Start{Variables: variables})
	}
	for _, test := range []struct {
		copies  []string // the variable's value in each running copy
		machine scalar.Tri
		ready   bool
		why     string
	}{
		{nil, scalar.Yes, false, "while the machine is in FIPS mode"},
		{nil, scalar.No, true, "by default"},
		{[]string{"unset"}, scalar.Yes, false, "while the machine is in FIPS mode"},
		{[]string{"unset"}, scalar.No, true, "by default"},
		{[]string{"1"}, scalar.No, false, "when run with GOLANG_FIPS=1"},
		{[]string{"1"}, scalar.Yes, false, "when run with GOLANG_FIPS=1"},
		{[]string{"0"}, scalar.Yes, true, "GOLANG_FIPS switches its FIPS mode off"},
		{[]string{""}, scalar.Yes, true, "GOLANG_FIPS switches its FIPS mode off"},
		{[]string{"true"}, scalar.Yes, true, "GOLANG_FIPS switches its FIPS mode off"},
		{[]string{"0"}, scalar.No, true, "by default"},
		{[]string{"0", "unset"}, scalar.Yes, false, "while the machine is in FIPS mode"},
		{[]string{"0", "unset"}, scalar.No, true, "by default"},
		{[]string{"0", "1", "1"}, scalar.No, false, "when run with GOLANG_FIPS=1"},
	} {
		processes := []processreport.Process{}
		for _, value := range test.copies {
			processes = append(processes, processreport.Process{Program: "/usr/bin/tool", Settings: map[string]string{fipsVariable: effect(value)}})
		}
		report := &hostreport.Report{FIPSMode: test.machine, GoPrograms: []goreport.Program{
			{Path: "/usr/bin/tool", GoVersion: "go1.26.3 (Red Hat 1.26.3-4.el10)", UsesTLS: true, OpenSSL: true}}}
		report.Machine.Administrator = scalar.Yes
		Collector{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: processes}, System: "linux",
			Same: func(path string) string { return path }})
		goprog.Finder{}.AnswerEntries(report)
		part := goprog.Finder{}.Stacks(report)[0]
		if ready := part.PostQuantum == hostreport.ReadyYes; ready != test.ready || !strings.Contains(part.Why, test.why) {
			t.Errorf("%q, machine %v: %s, %q", test.copies, test.machine, part.PostQuantum, part.Why)
		}
	}
	// A program that does not use OpenSSL takes no notice of it.
	report := &hostreport.Report{GoPrograms: []goreport.Program{{Path: "/usr/bin/tool", GoVersion: "go1.26.4", UsesTLS: true}}}
	Collector{}.MarkStarted(report, subject.StartedPrograms{Same: func(path string) string { return path }, Result: &processreport.Result{
		Processes: []processreport.Process{{Program: "/usr/bin/tool", Settings: map[string]string{fipsVariable: goreport.FIPSOn}}}}})
	if got := report.GoPrograms[0].RunningFIPS; len(got) != 0 {
		t.Errorf("another Go's program: %q", got)
	}
}

// Copies in containers: each program is judged by the settings of the containers
// that run it, and the reason names those whose settings leave ML-KEM out.
func TestContainers(t *testing.T) {
	const layers = "/var/lib/docker/overlay2/"
	process := func(program string, settings ...string) processreport.Process {
		p := processreport.Process{Program: program, Settings: map[string]string{}}
		for i := 0; i < len(settings); i += 2 {
			p.Settings[settings[i]] = settings[i+1]
		}
		return p
	}
	container := func(name, layer string, processes ...processreport.Process) subject.StartedContainer {
		return subject.StartedContainer{Name: name, Result: processreport.Result{Processes: processes},
			Is: func(program, path string) bool { return path == layers+layer+"/diff"+program }}
	}
	off := process("/app", "GODEBUG", "tlsmlkem=0")
	unread := process("/app")
	unread.EnvironmentUnread = true
	broken := container("broken", "a")
	broken.Unread = true
	const ordinary, redHatGo = "go1.26.4", "go1.26.3 (Red Hat 1.26.3-4.el10)"
	for _, test := range []struct {
		name       string
		version    string
		defaults   string
		containers []subject.StartedContainer
		ready      bool
		why        string // the whole reason
		unchecked  string
	}{
		{"none running", ordinary, "", nil, true, "offers X25519MLKEM768 by default", ""},
		{"switched off", ordinary, "", []subject.StartedContainer{container("web", "a", off)}, false,
			"ML-KEM switched off when run (GODEBUG tlsmlkem=0); seen in web", ""},
		{"one of two", ordinary, "", []subject.StartedContainer{container("api", "a", process("/app")), container("web", "a", off)}, false,
			"ML-KEM switched off when run (GODEBUG tlsmlkem=0); seen in web", ""},
		{"switched on", ordinary, "tlsmlkem=0", []subject.StartedContainer{container("web", "a", process("/app", "GODEBUG", "tlsmlkem=1"))}, true,
			"offers X25519MLKEM768 when run (GODEBUG tlsmlkem=1)", ""},
		{"off in the program itself", ordinary, "tlsmlkem=0", []subject.StartedContainer{container("web", "a", process("/app"))}, false,
			"built with ML-KEM switched off", ""},
		{"many", ordinary, "", []subject.StartedContainer{container("e", "a", off), container("d", "a", off), container("c", "a", off), container("b", "a", off, off)}, false,
			"ML-KEM switched off when run (GODEBUG tlsmlkem=0); seen in b, c, d and 1 more", ""},
		{"Red Hat's", redHatGo, "", []subject.StartedContainer{container("web", "a", process("/app", "GOLANG_FIPS", "on"))}, false,
			"Red Hat's Go built it to use OpenSSL, and such a program has no ML-KEM when run with GOLANG_FIPS=1; one built with Red Hat's Go 1.27 or later has it; seen in web", ""},
		{"another image's program of that name", ordinary, "", []subject.StartedContainer{container("web", "b", off)}, true,
			"offers X25519MLKEM768 by default (GODEBUG of running copies not checked: a copy in a container could not be looked at)", goreport.UncheckedContainer},
		{"another program", ordinary, "", []subject.StartedContainer{container("web", "a", process("/other", "GODEBUG", "tlsmlkem=0"))}, true,
			"offers X25519MLKEM768 by default", ""},
		{"an environment not read", ordinary, "", []subject.StartedContainer{container("web", "a", unread)}, true,
			"offers X25519MLKEM768 by default (GODEBUG of running copies not checked: some running programs could not be read)", goreport.UncheckedUnread},
		{"a container not read", ordinary, "", []subject.StartedContainer{broken}, true,
			"offers X25519MLKEM768 by default (GODEBUG of running copies not checked: a copy in a container could not be looked at)", goreport.UncheckedContainer},
	} {
		report := &hostreport.Report{FIPSMode: scalar.No, GoPrograms: []goreport.Program{{Path: layers + "a/diff/app", GoVersion: test.version,
			UsesTLS: true, DefaultGODEBUG: test.defaults, OpenSSL: test.version == redHatGo}}}
		report.Machine.Administrator = scalar.Yes
		Collector{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{}, System: "linux",
			Same: func(path string) string { return path }, Containers: test.containers})
		goprog.Finder{}.AnswerEntries(report)
		part := goprog.Finder{}.Stacks(report)[0]
		if ready := part.PostQuantum == hostreport.ReadyYes; ready != test.ready || part.Why != test.why {
			t.Errorf("%s: %s, %q", test.name, part.PostQuantum, part.Why)
		}
		if got := report.GoPrograms[0].RunningUnchecked; got != test.unchecked {
			t.Errorf("%s: unchecked %q", test.name, got)
		}
	}
}

// One image's program in two containers and another's of the same name: each
// container's settings go to its own image's.
func TestContainersApart(t *testing.T) {
	program := func(layer string) goreport.Program {
		return goreport.Program{Path: "/x/overlay2/" + layer + "/diff/app", GoVersion: "go1.26.4", UsesTLS: true}
	}
	run := func(name, layer, godebug string) subject.StartedContainer {
		return subject.StartedContainer{Name: name, Is: func(p, path string) bool { return path == "/x/overlay2/"+layer+"/diff"+p },
			Result: processreport.Result{Processes: []processreport.Process{{Program: "/app", Settings: map[string]string{"GODEBUG": godebug}}}}}
	}
	report := &hostreport.Report{GoPrograms: []goreport.Program{program("a"), program("b")}}
	report.Machine.Administrator = scalar.Yes
	Collector{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{}, System: "linux", Same: func(p string) string { return p },
		Containers: []subject.StartedContainer{run("one", "a", "tlsmlkem=0"), run("two", "b", ""), run("three", "b", "tlsmlkem=1")}})
	a, b := report.GoPrograms[0], report.GoPrograms[1]
	if len(a.ContainerCopies) != 1 || a.ContainerCopies[0] != (goreport.ContainerCopy{Container: "one", GODEBUG: "tlsmlkem=0"}) || a.RunningWithout {
		t.Errorf("a: %+v", a)
	}
	if len(b.ContainerCopies) != 2 || !b.RunningWithout || len(b.RunningGODEBUG) != 1 || a.RunningUnchecked+b.RunningUnchecked != "" {
		t.Errorf("b: %+v", b)
	}
}
