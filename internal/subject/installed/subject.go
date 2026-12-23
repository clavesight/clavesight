// Package installed is the packages subject (see package subject): the
// cryptography packages (or, on Windows, the installed programs) that no
// library the scan found belongs to.
//
// It shows and records what the scan has found; it does not collect it.
// Asking the package manager is a step of the scan itself, because the
// answers also say which package owns each library, Java installation and
// program the finders found (hostscan.collectPackages), and the signing keys
// need the package manager next. What is left over, the packages that own
// nothing found, is this subject's part of the report: on Windows the table
// of programs with cryptography of their own, and everywhere the package
// components of the CBOM.
package installed

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "packages"

// windowsManager is what the report calls the package manager on Windows,
// where the installed programs list themselves in the registry.
const windowsManager = "Windows installed programs"

// Subject is the packages as a subject. It holds nothing.
type Subject struct{}

var _ subject.Host = Subject{}

var _ subject.Referring = Subject{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (Subject) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "package:"}}
}

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the packages give no readiness part (the
// libraries they own do).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

// Collect does nothing: see the package comment.
func (Subject) Collect(*hostreport.Report, string, *subject.Workspace) {}

func (Subject) Present(report *hostreport.Report) bool { return len(report.Packages) > 0 }

// Judge judges nothing: a package with no library of its own needs no action.
func (Subject) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Readiness gives no parts.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Draw lists, on Windows, the installed programs that bring cryptography of
// their own (OpenSSL, Java, Python, a browser and so on), which can carry
// their own copies of libraries.
//
// Elsewhere the list is the cryptography packages that own no library in
// TLS AND SSH SOFTWARE: command-line tools (openssl, gnutls-bin), parts of
// libraries already listed (Nettle's libhogweed), the crypto policy's
// package. It is in the JSON report and the CBOM for a complete inventory,
// but not in the text: nothing in it is judged or needs action on its own,
// and an "openssl" package listed without a word made readers worry.
func (Subject) Draw(report *hostreport.Report, _ *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	if report.PackageManager != windowsManager {
		return
	}
	d.Heading("INSTALLED PROGRAMS WITH THEIR OWN CRYPTOGRAPHY")
	d.Explain("These installed programs bring cryptography of their own, and so can carry their own copies of libraries.")
	rows := [][]string{}
	for _, p := range report.Packages {
		rows = append(rows, []string{p.Name, d.NoneIfEmpty(p.Version), p.Publisher})
	}
	d.NamedTable(2, []string{"NAME", "VERSION", "PUBLISHER"}, rows)
}

// AddToCBOM adds a component for each package. Windows programs have no
// purl, so their reference is "package:windows:<name>@<version>", and they
// are applications, not libraries.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, p := range report.Packages {
		ref := "package:" + p.PURL
		if p.PURL == "" {
			ref = "package:" + p.Manager + ":" + p.Name + "@" + p.Version
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: ref, Name: p.Name, Version: p.Version, PURL: p.PURL,
			Library:    p.Manager != "windows",
			Publisher:  p.Publisher,
			Properties: []subject.Property{{Name: "clavesight:package-manager", Value: p.Manager}},
		})
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionPlatforms }
