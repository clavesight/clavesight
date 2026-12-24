package services

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// What cannot be told of a service's cause is said to be unknown.
func TestCauseUnknown(t *testing.T) {
	part := func(answer, why string) hostreport.PQPart {
		return hostreport.PQPart{Protocol: "TLS", What: "OpenSSL", Path: "/x", PostQuantum: answer, Why: why}
	}
	service := servicereport.Service{Port: 443, Programs: []string{"web"}}
	report := &hostreport.Report{Machine: hostreport.Machine{OS: "linux"}, ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{{Path: "/x", Programs: []string{"web"}}}}}
	if got := cause(report, service, []hostreport.PQPart{part(hostreport.ReadyUnknown, "")}); got != "Cause unknown: it has loaded OpenSSL, which may not offer ML-KEM as it is used here" {
		t.Errorf("one library: %q", got)
	}
	// A library of another protocol, or one with no file, is not the one it uses.
	ssh, nowhere := part(hostreport.ReadyNo, ""), part(hostreport.ReadyNo, "")
	ssh.Protocol, nowhere.Path = "SSH", ""
	if got := cause(report, service, []hostreport.PQPart{ssh, nowhere}); !strings.Contains(got, "was not identified") {
		t.Errorf("other parts: %q", got)
	}
	// SChannel is Windows' own.
	schannel := hostreport.PQPart{Protocol: "TLS", Name: "SChannel", What: "SChannel", PostQuantum: hostreport.ReadyNo}
	if got := librariesOf(report, service, []hostreport.PQPart{schannel}); len(got) != 0 {
		t.Errorf("on Linux: %+v", got)
	}
	// A Java server with no reason given is worded like any other.
	java := service
	java.Application = "Jetty"
	if got := cause(report, java, []hostreport.PQPart{part(hostreport.ReadyNo, "")}); !strings.Contains(got, "Cause: the library (OpenSSL cannot") {
		t.Errorf("Java with no reason: %q", got)
	}
}

// page takes down what a subject draws, a line for each thing.
type page struct {
	subject.Drawing // nil: anything not below is not expected
	lines           []string
}

func (p *page) add(line string)                 { p.lines = append(p.lines, line) }
func (p *page) Heading(text string)             { p.add(text) }
func (p *page) Explain(text string)             { p.add(text) }
func (p *page) Note(text string)                { p.add(text) }
func (p *page) List(heading string, l []string) { p.add(heading + " " + strings.Join(l, "; ")) }
func (p *page) HeadedTable(_ int, rows [][]string) {
	for _, row := range rows {
		p.add(strings.Join(row, " | "))
	}
}

func TestDraw(t *testing.T) {
	draw := func(report *hostreport.Report, v *judgement.Report) string {
		p := &page{}
		Subject{}.Draw(report, v, nil, p)
		return strings.Join(p.lines, "\n")
	}
	if got := draw(&hostreport.Report{}, &judgement.Report{}); got != "" {
		t.Errorf("no check made: %q", got)
	}

	const asRoot = "Run as root to name the unknown programs"
	unknown := servicereport.Service{Port: 9999, Programs: []string{processreport.UnknownProgram}, NotChecked: "reason one"}
	report := &hostreport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{unknown}}}
	got := draw(report, &judgement.Report{NonCompliant: []string{"something else: x"}})
	if !strings.Contains(got, "(no service answered with TLS)") || !strings.Contains(got, asRoot) || strings.Contains(got, "Non-compliant:") {
		t.Errorf("nothing answered: %q", got)
	}

	report.Machine.Administrator = scalar.Yes
	web := servicereport.Service{Port: 443, Programs: []string{"nginx"}, Service: "HTTPS", TLS: accepting("x25519", "X25519")}
	report.ServiceCheck.Services = append(report.ServiceCheck.Services, web)
	about := titleStart + "443: "
	got = draw(report, &judgement.Report{NonCompliant: []string{about + "one", "other: x"}, NotJudged: []string{about + "two"}, NotCovered: []string{about + "three"}})
	for _, want := range []string{"HTTPS | TLS 1.3 | x25519 | " + hostreport.ReadyNo, "reason one", "Non-compliant: " + about + "one\n",
		"Could not be judged: " + about + "two\n", "Not covered by the policy: " + about + "three"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	if strings.Contains(got, asRoot) {
		t.Error("an administrator is told to run it as root")
	}
}
