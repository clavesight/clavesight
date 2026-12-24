package goprog_test

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/goprog"
)

// sample is a Go program that uses TLS with the post-quantum default.
func sample() *hostreport.Report {
	return &hostreport.Report{GoPrograms: []goreport.Program{{
		Path: "/usr/bin/tool", GoVersion: "go1.25.3", UsesTLS: true,
		Primitives: []string{"Go-TLS-ML-KEM"},
	}}}
}

// TestStacks checks the readiness part: Go with ML-KEM is ready, and the
// part names the file, so the in-use analysis can tell if it is running.
func TestStacks(t *testing.T) {
	parts := goprog.Finder{}.Stacks(sample())
	if len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyYes || parts[0].File != "/usr/bin/tool" {
		t.Fatalf("parts %+v", parts)
	}
	r := sample()
	r.GoPrograms[0].Primitives = nil
	if parts := (goprog.Finder{}).Stacks(r); parts[0].PostQuantum != hostreport.ReadyNo {
		t.Errorf("a program without ML-KEM is %q", parts[0].PostQuantum)
	}
}

// The reason for a program that is not ready says which of the two cases it
// is, and whether that is how it was set up.
func TestNotReadyReason(t *testing.T) {
	for _, test := range []struct {
		version, reason string
		bySettings      bool
	}{
		{"go1.22.1", "built with a Go version that has no ML-KEM", false},
		{"go1.23.4", "built with a Go version that has no ML-KEM", false},
		{"go1.25.3 X:boringcrypto", "built with ML-KEM switched off", true},
		{"devel +0123abc", "offers no post-quantum key exchange by default", false},
		{"", "offers no post-quantum key exchange by default", false},
	} {
		report := sample()
		report.GoPrograms[0].GoVersion = test.version
		report.GoPrograms[0].Primitives = []string{"Go-TLS-no-post-quantum"}
		part := goprog.Finder{}.Stacks(report)[0]
		if part.PostQuantum != hostreport.ReadyNo || part.Why != test.reason || part.BySettings != test.bySettings {
			t.Errorf("%q: %q, by settings %v", test.version, part.Why, part.BySettings)
		}
	}
}

// TestCrowd checks the limit and the wording the output relies on.
func TestCrowd(t *testing.T) {
	prefix, limit, plural := goprog.Finder{}.Crowd()
	if limit != 3 || plural != "Go programs" || !strings.HasPrefix("TLS: Go program x", prefix) {
		t.Errorf("crowd %q %d %q", prefix, limit, plural)
	}
}

// ranWith is a program of Go 1.25 built with ML-KEM switched off, as Docker's
// is, given the GODEBUG settings of its running copies.
func ranWith(defaults string, version string, environments ...string) goreport.Program {
	g := goreport.Program{Path: "/usr/bin/tool", GoVersion: version, UsesTLS: true, DefaultGODEBUG: defaults, FIPSModule: "v1.0.0"}
	for _, environment := range environments { // as the collector records them
		if environment == "" {
			g.RunningWithout = true
		} else {
			g.RunningGODEBUG = append(g.RunningGODEBUG, environment)
		}
	}
	return answered(g)
}

// answered is a program with what it does worked out.
func answered(g goreport.Program) goreport.Program {
	report := &hostreport.Report{GoPrograms: []goreport.Program{g}}
	goprog.Finder{}.AnswerEntries(report)
	return report.GoPrograms[0]
}

// TestRunningSettings: GODEBUG in the environment of a running program
// replaces its defaults, one setting at a time, in both directions.
func TestRunningSettings(t *testing.T) {
	// Built with ML-KEM off, run with it on: ready.
	g := ranWith("tlsmlkem=0,tls10server=1", "go1.25.3", "tlsmlkem=1")
	if g.Primitives[0] != "Go-TLS-ML-KEM" || !strings.Contains(strings.Join(g.Capabilities, ";"), "X25519MLKEM768") {
		t.Errorf("run with tlsmlkem=1: %v %v", g.Primitives, g.Capabilities)
	}
	if !strings.Contains(strings.Join(g.Capabilities, ";"), "FIPS 140-3") {
		t.Errorf("the program's own capabilities were lost: %v", g.Capabilities)
	}
	// The program's other defaults still apply: TLS 1.0 stays allowed.
	if allowed := allowedChecks(g); allowed != "TLS 1.0 and 1.1 as a server (tls10server=1)" {
		t.Errorf("allowed: %s", allowed)
	}
	if want := []string{"tlsmlkem=1"}; strings.Join(g.RunningGODEBUG, ",") != strings.Join(want, ",") {
		t.Errorf("RunningGODEBUG %v", g.RunningGODEBUG)
	}

	// Built ready, run with ML-KEM off, and an old behaviour turned on.
	g = ranWith("", "go1.25.3", "tlsmlkem=0,tls3des=1")
	if g.Primitives[0] != "Go-TLS-no-post-quantum" {
		t.Errorf("run with tlsmlkem=0: %v", g.Primitives)
	}
	if allowed := allowedChecks(g); allowed != "3DES cipher suites (tls3des=1)" {
		t.Errorf("allowed: %s", allowed)
	}

	// Two copies that differ: the weaker answer.
	g = ranWith("", "go1.25.3", "", "tlsmlkem=0")
	if g.Primitives[0] != "Go-TLS-no-post-quantum" || len(g.RunningGODEBUG) != 1 {
		t.Errorf("one copy without ML-KEM: %v %v", g.Primitives, g.RunningGODEBUG)
	}
	g = ranWith("", "go1.25.3", "tls3des=1", "tlsmlkem=0")
	if g.Primitives[0] != "Go-TLS-no-post-quantum" || allowedChecks(g) != "3DES cipher suites (tls3des=1)" {
		t.Errorf("two different settings: %v, %s", g.Primitives, allowedChecks(g))
	}
}

// TestRunningSettingsChangeNothingElse: with no setting, no TLS or no version
// that can be read, a program is as the file says.
func TestRunningSettingsChangeNothingElse(t *testing.T) {
	for name, g := range map[string]goreport.Program{
		"no setting": ranWith("tlsmlkem=0", "go1.25.3", "", ""),
		"no copies":  ranWith("tlsmlkem=0", "go1.25.3"),
		"old Go":     ranWith("", "go1.22.1", "tlsmlkem=1"),
		"unreadable": ranWith("", "devel go1.26-abc", "tlsmlkem=1"),
	} {
		want := "Go-TLS-no-post-quantum"
		if name == "unreadable" {
			want = ""
		}
		if got := strings.Join(g.Primitives, ","); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	// Go 1.22 has no ML-KEM, whatever it is told.
	if g := ranWith("", "go1.22.1", "tlsmlkem=1"); g.Primitives[0] != "Go-TLS-no-post-quantum" {
		t.Errorf("Go 1.22: %v", g.Primitives)
	}
	if g := answered(goreport.Program{GoVersion: "go1.25.3", UsesTLS: false}); len(g.Primitives) != 0 {
		t.Errorf("a program with no TLS: %+v", g)
	}
}

// TestRunningSettingsInTheStacks: the readiness part says where its answer comes from.
func TestRunningSettingsInTheStacks(t *testing.T) {
	r := &hostreport.Report{GoPrograms: []goreport.Program{
		ranWith("tlsmlkem=0", "go1.25.3", "tlsmlkem=1"),
	}}
	parts := goprog.Finder{}.Stacks(r)
	if parts[0].PostQuantum != hostreport.ReadyYes || !strings.Contains(parts[0].Why, "when run (GODEBUG tlsmlkem=1)") {
		t.Errorf("turned on: %+v", parts[0])
	}
	r.GoPrograms[0] = ranWith("", "go1.25.3", "tlsmlkem=0")
	parts = goprog.Finder{}.Stacks(r)
	if parts[0].PostQuantum != hostreport.ReadyNo || !strings.Contains(parts[0].Why, "switched off when run (GODEBUG tlsmlkem=0)") {
		t.Errorf("turned off: %+v", parts[0])
	}
}

// allowedChecks lists the older behaviours a program allows.
func allowedChecks(g goreport.Program) string {
	list := []string{}
	for _, c := range g.Checks {
		if c.Status == "allowed" {
			list = append(list, c.Name+" ("+c.Setting+")")
		}
	}
	return strings.Join(list, "; ")
}
