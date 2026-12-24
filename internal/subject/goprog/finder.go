package goprog

// The Go programs as a finder (see subject.Finder): the disk search offers
// every executable file, and what Read recognises as a Go program becomes
// an item of the machine's inventory, with its readiness part, verdicts, row
// of the TLS AND SSH SOFTWARE table and CBOM component.

import (
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the finder's name.
const Name = "go-program"

// RootListTopic is what a Go program that carries Go's fallback list of
// root certificates is noted under, for the trust stores to read.
const RootListTopic subject.Topic = "go-root-list"

// How many Go programs the readiness line lists, and how their reasons start.
const (
	crowdLimit      = 3
	crowdReasonText = "TLS: Go program "
)

// Finder is the Go programs as a finder. It holds nothing.
type Finder struct{}

var (
	_ subject.Finder    = Finder{}
	_ subject.Owned     = Finder{}
	_ subject.Stacked   = Finder{}
	_ subject.Tabled    = Finder{}
	_ subject.Providing = Finder{}
	_ subject.Crowded   = Finder{}
)

var _ subject.Referring = Finder{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (Finder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "go:"}}
}

func (Finder) Name() string { return Name }

func (Finder) Present(report *hostreport.Report) bool { return len(report.GoPrograms) > 0 }

// Wants says whether a file is worth checking for a Go program: on Windows
// a .exe, elsewhere a file marked executable.
func (Finder) Wants(path string, entry fs.DirEntry) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Ext(entry.Name()), ".exe")
	}
	info, err := entry.Info()
	return err == nil && info.Mode().Perm()&0o111 != 0
}

// Recognise reads the file; a Go program is added to the report. A Go
// program that carries Go's list of root certificates is noted for the trust
// stores (not one inside a container, whose roots are not the machine's). The
// file is not taken: a Go program can have OpenSSL built in too.
func (Finder) Recognise(report *hostreport.Report, path, full string, found subject.Found) bool {
	program, isGo := Read(full)
	if !isGo {
		return false
	}
	addProgram(report, program, path, found)
	return false
}

// addProgram adds a Go program to the report under its path on the machine.
func addProgram(report *hostreport.Report, program Program, path string, found subject.Found) {
	program.Path = path
	report.GoPrograms = append(report.GoPrograms, reportProgram(program))
	if program.RootList && containers.Top(path) == "" {
		found.Note(RootListTopic, path)
	}
}

// reportProgram turns a Go program into the report's form.
func reportProgram(p Program) goreport.Program {
	return goreport.Program{
		Path: p.Path, GoVersion: p.GoVersion, MainModule: p.MainModule, Version: p.Version,
		UsesTLS: p.UsesTLS, DefaultGODEBUG: p.DefaultGODEBUG, CryptoModules: p.CryptoModules,
		FIPSModule: p.FIPSModule, BoringCrypto: p.BoringCrypto, OpenSSL: p.OpenSSL,
	}
}

func (Finder) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, g := range report.GoPrograms {
		paths = append(paths, g.Path)
	}
	return paths
}

func (Finder) Paths(report *hostreport.Report) []string { return Finder{}.Files(report) }

func (Finder) SetPackage(report *hostreport.Report, path string, p *softwarereport.Package) {
	for i := range report.GoPrograms {
		if report.GoPrograms[i].Path == path {
			report.GoPrograms[i].Package = p
		}
	}
}

// Judge classifies what each program's TLS offers by default, and each older
// behaviour it still allows.
func (Finder) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		where := goreport.ProgramItem(*g)
		if len(g.Primitives) > 0 {
			verdict := c.Classify(subject.ProtocolHost, "Go", g.Primitives)
			f.Judge(goreport.PartGoProgram, g.Path, verdict)
			f.NoteItem(where, verdict)
		}
		for k := range g.Checks {
			check := &g.Checks[k]
			if check.Status != "allowed" {
				continue
			}
			verdict := c.Classify(subject.ProtocolHost, check.Name, check.Primitives)
			f.Judge(goreport.PartGoCheck, settingreport.CheckItem(g.Path, check.Name), verdict)
			f.NoteAbout(where, "allows "+check.Name+" ("+check.Setting+")", verdict)
		}
	}
}

// Stacks gives a part for each program that uses TLS: whether it offers
// the post-quantum key exchange by default.
func (Finder) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, g := range report.GoPrograms {
		if !g.UsesTLS {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "Go program", Version: g.GoVersion, What: "Go program " + filepath.Base(g.Path) + " (" + g.GoVersion + ")", Path: g.Path, OtherNames: len(g.OtherPaths)}, File: g.Path}
		// Settings in the environment of the running program replace its
		// defaults, so the words say where the answer comes from.
		runs := len(g.RunningGODEBUG) > 0
		switch {
		case slices.Contains(g.Primitives, catalogue.GoMLKEM) && report.FIPSMode.IsYes() && slices.Contains(g.RunningFIPS, goreport.FIPSOff):
			// All its copies are out of the machine's FIPS mode.
			part.Ready("offers X25519MLKEM768 when run (GOLANG_FIPS switches its FIPS mode off)")
		case slices.Contains(g.Primitives, catalogue.GoMLKEM) && runs:
			part.Ready("offers X25519MLKEM768 when run (GODEBUG " + strings.Join(g.RunningGODEBUG, " or ") + ")")
		case slices.Contains(g.Primitives, catalogue.GoMLKEM):
			part.Ready("offers X25519MLKEM768 by default")
		case slices.Contains(g.Primitives, catalogue.GoKyberDraft):
			part.NotReady("offers only the pre-standard Kyber draft")
		case fipsReason(&g, report.FIPSMode.IsYes()) != "":
			part.NotReadyBySettings(fipsReason(&g, report.FIPSMode.IsYes()))
		case runs:
			if _, bySettings := noPostQuantum(g.GoVersion); bySettings {
				part.NotReadyBySettings("ML-KEM switched off when run (GODEBUG " + strings.Join(g.RunningGODEBUG, " or ") + ")")
			} else {
				part.NotReady("offers no post-quantum key exchange (GODEBUG " + strings.Join(g.RunningGODEBUG, " or ") + " when run)")
			}
		default:
			if reason, bySettings := noPostQuantum(g.GoVersion); bySettings {
				part.NotReadyBySettings(reason)
			} else {
				part.NotReady(reason)
			}
		}
		part.Why += weakContainers(&g, report.FIPSMode.IsYes())
		if g.RunningUnchecked != "" {
			part.Why += " (GODEBUG of running copies not checked: " + uncheckedText(g.RunningUnchecked) + ")"
		}
		parts = append(parts, part)
	}
	return subject.OfKind(hostreport.KindProgram, parts)
}

// Rows is what the Go programs add to the software tables.
func (f Finder) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance: f.compliance(report, v, d),
		Findings:   f.findingsShown(report),
	}
}

// compliance gives each program's COMPLIANCE cell: its verdict, and the older
// behaviours it allows that the policy rejects.
func (Finder) compliance(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, g := range report.GoPrograms {
		also := []string{}
		for _, check := range g.Checks {
			if check.Status == "allowed" && v.Of(goreport.PartGoCheck, settingreport.CheckItem(g.Path, check.Name)).Classification == nonCompliant {
				also = append(also, check.Name)
			}
		}
		cells[g.Path] = d.PolicyColumn(v.Of(goreport.PartGoProgram, g.Path), also)
	}
	return cells
}

// nonCompliant is the policy's classification of what it rejects.
const nonCompliant = "non-compliant"

// findingsShown are the programs that are rows of the table: those that use
// TLS, and only where the report has readiness answers (a report saved
// before they existed has none).
func (Finder) findingsShown(report *hostreport.Report) []string {
	items := []string{}
	if report.PQReadiness == nil {
		return items
	}
	for _, g := range report.GoPrograms {
		if g.UsesTLS {
			items = append(items, goreport.ProgramItem(g))
		}
	}
	return items
}

// ref is the program's reference in the CBOM.
func ref(g goreport.Program) string { return "go:" + g.Path + "@" + g.GoVersion }

// AddToCBOM adds a component of type "application" for each program.
func (Finder) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, g := range report.GoPrograms {
		properties := []subject.Property{
			{Name: "clavesight:path", Value: g.Path},
			{Name: "clavesight:go-version", Value: g.GoVersion},
			{Name: "clavesight:uses-crypto-tls", Value: boolText(g.UsesTLS)},
		}
		for _, path := range g.OtherPaths {
			properties = append(properties, subject.Property{Name: "clavesight:other-path", Value: path})
		}
		if g.MainModule != "" {
			properties = append(properties, subject.Property{Name: "clavesight:main-module", Value: strings.TrimSpace(g.MainModule + " " + g.Version)})
		}
		if g.Package != nil {
			properties = append(properties, subject.Property{Name: "clavesight:package", Value: g.Package.Name + " " + g.Package.Version})
		}
		if g.DefaultGODEBUG != "" {
			properties = append(properties, subject.Property{Name: "clavesight:default-godebug", Value: g.DefaultGODEBUG})
		}
		if g.OpenSSL {
			properties = append(properties, subject.Property{Name: "clavesight:uses-openssl", Value: boolText(true)})
		}
		for _, effect := range g.RunningFIPS {
			properties = append(properties, subject.Property{Name: "clavesight:running-golang-fips", Value: effect})
		}
		for _, setting := range g.RunningGODEBUG {
			properties = append(properties, subject.Property{Name: "clavesight:running-godebug", Value: setting})
		}
		for _, one := range g.ContainerCopies {
			properties = append(properties, subject.Property{Name: "clavesight:running-in", Value: one.Container})
		}
		if g.RunningUnchecked != "" {
			properties = append(properties, subject.Property{Name: "clavesight:running-godebug-unchecked", Value: uncheckedText(g.RunningUnchecked)})
		}
		for _, module := range g.CryptoModules {
			properties = append(properties, subject.Property{Name: "clavesight:crypto-module", Value: module})
		}
		for _, capability := range g.Capabilities {
			properties = append(properties, subject.Property{Name: "clavesight:capability", Value: capability})
		}
		if len(g.Primitives) > 0 {
			properties = append(properties, subject.Property{Name: "clavesight:primitives", Value: strings.Join(g.Primitives, ", ")})
		}
		for _, check := range g.Checks {
			properties = append(properties, subject.Property{Name: "clavesight:check", Value: check.Name + ": " + check.Status + " (" + check.Setting + ")"})
		}
		purl := ""
		if g.Package != nil {
			purl = g.Package.PURL
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: ref(g), Name: baseName(g.Path), Version: g.Version, PURL: purl, Properties: properties,
		})
	}
}

// boolText writes a bool as the CBOM always has ("true" or "false").
func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

// baseName gives the last part of a path, from Windows (C:\x\y.exe) or
// anywhere else (/usr/bin/y): a results file made on one system may be
// turned into a CBOM on another, so filepath.Base is not enough.
func baseName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}

// Provides says which programs can negotiate the post-quantum TLS key
// exchange.
func (Finder) Provides(report *hostreport.Report, b subject.CBOM) {
	for _, g := range report.GoPrograms {
		if slices.Contains(g.Primitives, catalogue.GoMLKEM) {
			b.ProvidesPostQuantumTLS(ref(g))
		}
	}
}

// Crowd says the machine's readiness line lists only the first three Go
// programs: a developer's machine can have dozens.
func (Finder) Crowd() (prefix string, limit int, plural string) {
	return crowdReasonText, crowdLimit, "Go programs"
}

// noPostQuantum says why a program offers no post-quantum key exchange, and
// whether that is how it was set up. Go has it on by default from 1.24, so
// such a program was built with it switched off (GODEBUG tlsmlkem=0), which
// the environment can switch back on. An older one has to be built again.
// For a version that cannot be read, neither can be said.
func noPostQuantum(goVersion string) (reason string, bySettings bool) {
	minor, known := catalogue.GoVersion(goVersion)
	if !known {
		return "offers no post-quantum key exchange by default", false
	}
	// The version itself is not repeated: the part's name already gives it.
	if catalogue.GoHasMLKEM(minor) {
		return "built with ML-KEM switched off", true
	}
	return "built with a Go version that has no ML-KEM", false
}
