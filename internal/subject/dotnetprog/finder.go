package dotnetprog

// The .NET Framework programs as a finder (see subject.Finder): the disk
// search offers every .exe file on Windows, and a program that will stay
// below TLS 1.3 becomes an item of the machine's inventory, with its
// readiness part, verdict, cell of the TLS AND SSH SOFTWARE table and CBOM
// component. A program that can use TLS 1.3 is not listed.

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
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

// Wants says whether a file is worth checking: a .exe, on Windows (the
// .NET Framework is Windows only).
func (Finder) Wants(path string, entry fs.DirEntry) bool {
	return runtime.GOOS == "windows" && strings.EqualFold(filepath.Ext(entry.Name()), ".exe")
}

// Recognise reads the file. A .NET Framework program is taken, whether or
// not it is listed: the search does not look at it further. It is listed
// only if it stays below TLS 1.3 and is not in the Windows folder, whose
// programs follow the installed framework and are not the machine's own
// software.
func (Finder) Recognise(report *hostreport.Report, path, full string, found subject.Found) bool {
	program, isDotNet := Read(full)
	if !isDotNet {
		return false
	}
	if below, why := program.StaysBelowTLS13(systemDefault(report.DotNet)); below && !underSystemRoot(full) {
		report.DotNetPrograms = append(report.DotNetPrograms, dotnetreport.Program{
			Path: path, Target: program.Target, Config: program.Config, Why: why,
			Primitives: []string{PrimitiveBelowTLS13}})
	}
	return true
}

// underSystemRoot says whether a file is in the Windows folder.
func underSystemRoot(path string) bool {
	root := os.Getenv("SystemRoot")
	return root != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(root)+string(filepath.Separator))
}

// systemDefault says whether the registry makes every .NET Framework
// program use the system's TLS versions (SystemDefaultTlsVersions is 1 for
// 64-bit and 32-bit programs alike).
func systemDefault(d *dotnetreport.Framework) bool {
	if d == nil {
		return false
	}
	seen := false
	for _, s := range d.Settings {
		if s.Runtime != "v4.0.30319" {
			continue
		}
		seen = true
		if s.SystemDefaultTLSVersions != "1" {
			return false
		}
	}
	return seen
}

func (Finder) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, d := range report.DotNetPrograms {
		paths = append(paths, d.Path)
	}
	return paths
}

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

// baseName gives the last part of a path, from Windows (C:\x\y.exe) or
// anywhere else: a results file made on one system may be turned into a
// CBOM on another, so filepath.Base is not enough.
func baseName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}
