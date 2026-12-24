// Package wincrypto is the Windows cryptography subject (see package subject): Windows' own
// cryptography files and the public-key algorithms CNG offers. It holds
// facts only (no verdicts and no readiness answer): the files are shown with
// their versions, and the algorithms show whether this Windows has ML-KEM
// and ML-DSA.
//
// This package works only from the report: it draws the WINDOWS CRYPTOGRAPHY
// section and adds the CBOM components. Reading is in
// scan/host/collectors/wincrypto.
package wincrypto

import (
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "windows-crypto"

// Subject is Windows' cryptography as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host = Subject{}
	_ subject.Able = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: it gives no readiness parts.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool { return report.WindowsCrypto != nil }

// Abilities says which post-quantum algorithms CNG has.
func (Subject) Abilities(report *hostreport.Report) []hostreport.Ability {
	if report.WindowsCrypto == nil {
		return nil
	}
	return []hostreport.Ability{{Part: windowsreport.PartWindowsCrypto, Item: "CNG", Name: "Windows cryptography (CNG)",
		Capabilities: Capabilities(report.WindowsCrypto.CNGAlgorithms)}}
}

// Readiness gives no parts.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Judge does nothing: the policy has no rule for these facts.
func (Subject) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Draw lists Windows' cryptography files and the public-key algorithms CNG
// offers.
func (Subject) Draw(report *hostreport.Report, _ *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	w := report.WindowsCrypto
	d.Heading("WINDOWS CRYPTOGRAPHY")
	d.Explain("CNG is Windows' own cryptography, which SChannel and many programs use.")
	d.Subheading("System files")
	rows := [][]string{}
	for _, f := range w.SystemFiles {
		rows = append(rows, []string{f.Name, d.NoneIfEmpty(f.Version), f.Role})
	}
	d.NamedTable(4, []string{"FILE", "VERSION", "ROLE"}, rows)
	d.Subheading("Public-key algorithms CNG offers")
	byKind := map[string][]string{}
	kinds := []string{}
	for _, a := range w.CNGAlgorithms {
		if byKind[a.Kind] == nil {
			kinds = append(kinds, a.Kind)
		}
		byKind[a.Kind] = append(byKind[a.Kind], a.Name)
	}
	rows = [][]string{}
	for _, kind := range kinds {
		rows = append(rows, []string{kind + ":", strings.Join(byKind[kind], ", ")})
	}
	d.Table(4, rows)
	if can := Capabilities(w.CNGAlgorithms); len(can) > 0 {
		d.Line(4, fmt.Sprintf("Post-quantum: %s (in CNG; SChannel uses them only if its groups list names them)", strings.Join(can, ", ")))
	}
}

// AddToCBOM adds a library component for each of Windows' cryptography
// files. CNG's algorithm list goes on bcryptprimitives.dll, which holds
// them.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	w := report.WindowsCrypto
	for _, f := range w.SystemFiles {
		properties := []subject.Property{{Name: "clavesight:found-by", Value: "Windows system file"}, {Name: "clavesight:role", Value: f.Role}}
		if f.Name == "bcryptprimitives.dll" {
			names := []string{}
			for _, a := range w.CNGAlgorithms {
				names = append(names, a.Name+" ("+a.Kind+")")
			}
			properties = append(properties, subject.Property{Name: "clavesight:cng-algorithms", Value: strings.Join(names, ", ")})
			for _, capability := range Capabilities(w.CNGAlgorithms) {
				properties = append(properties, subject.Property{Name: "clavesight:capability", Value: capability})
			}
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: "library:" + f.Path + "@" + f.Version, Name: f.Name, Version: f.Version,
			Library: true, Description: f.Description, Publisher: "Microsoft Corporation", Properties: properties,
		})
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionPlatforms }
