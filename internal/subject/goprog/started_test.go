package goprog

import (
	"strings"
	"testing"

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
	Finder{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/bin/on", Settings: map[string]string{"GODEBUG": "tlsmlkem=1"}},
		{Program: "/usr/bin/plain"},
		{Program: "/usr/bin/other", Settings: map[string]string{"GODEBUG": "tlsmlkem=1"}},
	}}, Same: func(path string) string { return path }})
	Finder{}.AnswerEntries(report)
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
		Finder{}.MarkStarted(report, subject.StartedPrograms{Result: c.result, System: c.goos, Same: func(path string) string { return path }})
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
	setting := Finder{}.StartSettings()[1]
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
		Finder{}.MarkStarted(report, subject.StartedPrograms{Result: &processreport.Result{Processes: processes}, System: "linux",
			Same: func(path string) string { return path }})
		Finder{}.AnswerEntries(report)
		part := Finder{}.Stacks(report)[0]
		if ready := part.PostQuantum == hostreport.ReadyYes; ready != test.ready || !strings.Contains(part.Why, test.why) {
			t.Errorf("%q, machine %v: %s, %q", test.copies, test.machine, part.PostQuantum, part.Why)
		}
	}
	// A program that does not use OpenSSL takes no notice of it.
	report := &hostreport.Report{GoPrograms: []goreport.Program{{Path: "/usr/bin/tool", GoVersion: "go1.26.4", UsesTLS: true}}}
	Finder{}.MarkStarted(report, subject.StartedPrograms{Same: func(path string) string { return path }, Result: &processreport.Result{
		Processes: []processreport.Process{{Program: "/usr/bin/tool", Settings: map[string]string{fipsVariable: goreport.FIPSOn}}}}})
	if got := report.GoPrograms[0].RunningFIPS; len(got) != 0 {
		t.Errorf("another Go's program: %q", got)
	}
}
