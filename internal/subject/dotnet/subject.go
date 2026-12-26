// Package dotnet is the .NET Framework settings subject (see package
// subject): the two registry values that decide which TLS versions .NET
// Framework programs use. Programs use SChannel, but an old one picks the
// TLS versions itself, and so never uses TLS 1.3, where ML-KEM is, unless the
// machine says otherwise (package data/dotnetrules). The programs themselves, found by
// the disk search, are in package dotnetprog.
//
// This package works only from the report, so a saved one is judged in the same
// way: which programs the settings limit, the readiness parts, the
// .NET FRAMEWORK section of the report and its property on the machine's CBOM
// component (this file). Reading the registry is in
// scan/host/collectors/dotnet.
package dotnet

import (
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/data/dotnetrules"
	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "dotnet-framework"

// Subject is the .NET Framework's settings as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host      = Subject{}
	_ subject.Stacked   = Subject{}
	_ subject.Described = Subject{}
)

// Name is the subject's name. The .NET program finder needs what this subject
// collects, so the scan collects it before the disk search (see
// subject.Needing).
func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer, which
// is worked out with the libraries' (see subject.Stacked).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool { return report.DotNet != nil }

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Judge does nothing: the settings have no rule of their own. What they mean
// for the programs is judged with the programs (package dotnetprog).
func (Subject) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Stacks gives the .NET Framework's entries in the readiness summary. .NET
// programs use SChannel, which has its own entry, so only what stops them
// using its ML-KEM is listed.
func (Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	d := report.DotNet
	if d == nil {
		return nil
	}
	parts := []hostreport.PQPart{}
	off := []string{}
	for _, s := range d.Settings {
		systemDefault, strong := s.InForce("", "")
		if s.Runtime == "v4.0.30319" && dotnetrules.LimitOf(d.Version, systemDefault, strong) == dotnetrules.AllPrograms {
			off = append(off, s.Programs)
		}
	}
	if len(off) > 0 {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: ".NET Framework", Version: d.Version, What: ".NET Framework " + d.Version, PostQuantum: hostreport.ReadyNo, BySettings: true,
			Why: offReason(d) + " for " + strings.Join(off, " and ") + " programs, so they do not use TLS 1.3"})
	}
	if d.Version35 {
		parts = append(parts, hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: ".NET Framework", Version: "3.5", What: ".NET Framework 3.5", PostQuantum: hostreport.ReadyNo,
			Why: "its programs have no TLS 1.3"})
	}
	return subject.OfKind(hostreport.KindRuntime, subject.Settings(parts))
}

// offReason names the values that keep every program below TLS 1.3: before
// 4.8 the first is enough.
func offReason(d *dotnetreport.Framework) string {
	if dotnetrules.Older(d.Version, 8) {
		return "`SystemDefaultTlsVersions` is 0"
	}
	return "`SystemDefaultTlsVersions` and `SchUseStrongCrypto` are 0"
}

// Draw shows the .NET Framework's TLS settings.
func (Subject) Draw(report *hostreport.Report, _ *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	f := report.DotNet
	d.Heading(".NET FRAMEWORK")
	d.Explain("These settings decide which TLS versions .NET Framework programs use.")
	versions := []string{}
	if f.Version != "" {
		versions = append(versions, f.Version)
	}
	if f.Version35 {
		versions = append(versions, "3.5")
	}
	d.Table(2, [][]string{{"Installed:", strings.Join(versions, ", ")}})
	shown := func(value, appContext string) string {
		switch {
		case value != "":
			return value
		case appContext != "":
			return appContext + " (AppContext)"
		}
		return "not set"
	}
	rows := [][]string{{"RUNTIME", "PROGRAMS", "SYSTEMDEFAULTTLSVERSIONS", "SCHUSESTRONGCRYPTO"}}
	for _, s := range f.Settings {
		rows = append(rows, []string{s.Runtime, s.Programs, shown(s.SystemDefaultTLSVersions, s.AppContextSystemDefault), shown(s.SchUseStrongCrypto, s.AppContextStrongCrypto)})
	}
	d.HeadedTable(2, rows)
}

// AddToCBOM adds nothing of its own: the settings are properties of the
// machine's component (see MachineProperties).
func (Subject) AddToCBOM(*hostreport.Report, subject.CBOM) {}

// MachineProperties gives one property for each setting, for the machine's
// CBOM component.
func (Subject) MachineProperties(report *hostreport.Report) []subject.Property {
	properties := []subject.Property{}
	for _, s := range report.DotNet.Settings {
		text := fmt.Sprintf("%s, %s programs: SystemDefaultTlsVersions %q, SchUseStrongCrypto %q (empty = not set)",
			s.Runtime, s.Programs, s.SystemDefaultTLSVersions, s.SchUseStrongCrypto)
		if s.AppContextSystemDefault != "" || s.AppContextStrongCrypto != "" {
			text += fmt.Sprintf("; AppContext switches in their place: %q, %q", s.AppContextSystemDefault, s.AppContextStrongCrypto)
		}
		properties = append(properties, subject.Property{Name: "clavesight:dotnet-framework", Value: text})
	}
	return properties
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionPlatforms }
