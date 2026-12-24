// Package dotnetprog is the .NET Framework programs that the disk search finds, as a
// finder (see subject.Finder): a program that will stay below TLS 1.3, where ML-KEM
// is, becomes an item of the machine's inventory, with its readiness part, verdict,
// cell of the TLS AND SSH SOFTWARE table and CBOM component. A program that can use
// TLS 1.3 is not listed.
//
// This package works only from the report, so a saved one is judged in the same way.
// Reading the programs is in scan/host/collectors/dotnetprog, which also works out
// which of them stay below.
package dotnetprog

import (
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/dotnet"
)

// Name is the finder's name.
const Name = "dotnet-program"

// subject.ProtocolHost is the policy's name for the host rules (the test checks it
// still matches the policy's constant), and policyName the name the policy
// rules use for these programs.
const (
	policyName = ".NET"
)

// Primitives for the policy.
const (
	// PrimitiveBelowTLS13 is a program that will not use TLS 1.3.
	PrimitiveBelowTLS13 = "DotNet-program-below-TLS-1.3"
)

// AllPrimitives lists the primitives only this package gives, for the policy
// coverage test.
func AllPrimitives() []string { return []string{PrimitiveBelowTLS13} }

// Finder is the .NET Framework programs as a finder. It holds nothing.
type Finder struct{}

var (
	_ subject.Finder  = Finder{}
	_ subject.Stacked = Finder{}
	_ subject.Needing = Finder{}
	_ subject.Tabled  = Finder{}
)

func (Finder) Name() string { return Name }

// Needs (subject.Needing): the framework's settings can make every program use
// the system's TLS versions.
func (Finder) Needs() []string { return []string{dotnet.Name} }

func (Finder) Present(report *hostreport.Report) bool { return len(report.DotNetPrograms) > 0 }

// Judge classifies each listed program (they all stay below TLS 1.3).
func (Finder) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.DotNetPrograms {
		d := &report.DotNetPrograms[i]
		verdict := c.Classify(subject.ProtocolHost, policyName, d.Primitives)
		f.Judge(dotnetreport.PartDotNetProgram, d.Path, verdict)
		f.NoteItem(dotnetreport.ProgramItem(*d), verdict)
	}
}

// Stacks gives a part for each program: it will not use TLS 1.3, so not
// the post-quantum key exchange.
func (Finder) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, d := range report.DotNetPrograms {
		parts = append(parts, subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: ".NET Framework program", What: ".NET Framework program " + filepath.Base(d.Path),
			Path: d.Path, PostQuantum: hostreport.ReadyNo, Why: d.Why, BySettings: true}, File: d.Path})
	}
	return subject.OfKind(hostreport.KindProgram, parts)
}

// Rows is what the .NET programs add to the software tables.
func (f Finder) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance: f.compliance(report, v, d),
		Findings:   f.findingsShown(report),
	}
}

// compliance gives each program's COMPLIANCE cell.
func (Finder) compliance(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, p := range report.DotNetPrograms {
		cells[p.Path] = d.PolicyColumn(v.Of(dotnetreport.PartDotNetProgram, p.Path), nil)
	}
	return cells
}

// findingsShown are the programs that are rows of the table, and only where
// the report has readiness answers.
func (Finder) findingsShown(report *hostreport.Report) []string {
	items := []string{}
	if report.PQReadiness == nil {
		return items
	}
	for _, d := range report.DotNetPrograms {
		items = append(items, dotnetreport.ProgramItem(d))
	}
	return items
}

// AddToCBOM adds a component of type "application" for each program.
func (Finder) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, d := range report.DotNetPrograms {
		b.AddApplication(subject.ApplicationComponent{
			Ref: "dotnet:" + d.Path, Name: baseName(d.Path),
			Properties: []subject.Property{
				{Name: "clavesight:path", Value: d.Path},
				{Name: "clavesight:built-for", Value: ".NET Framework " + d.Target},
				{Name: "clavesight:why", Value: d.Why},
			}})
	}
}

var _ subject.Referring = Finder{}

// MachineRefs says that a machine depends on its programs. Nothing in a
// program's reference tells two versions apart, so they are each machine's own
// (subject.Referring).
func (Finder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "dotnet:", PerMachine: true}}
}

// baseName gives the last part of a path, from Windows (C:\x\y.exe) or
// anywhere else: a results file made on one system may be turned into a
// CBOM on another, so filepath.Base is not enough.
func baseName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}
