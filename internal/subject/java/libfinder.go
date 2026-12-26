package java

// The libraries inside Java archives as a finder (see subject.Finder): each
// cryptography library found in one (Bouncy Castle and the like) is an item of the
// machine's inventory. Bouncy Castle's TLS part is a row of the TLS AND SSH
// SOFTWARE table, with a readiness answer, and so are the SSH libraries; every other
// library is a row of
// the table of other libraries.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// LibraryName is the finder's name.
const LibraryName = "java-library"

// LibraryFinder is the libraries inside Java archives as a finder. It holds
// nothing.
type LibraryFinder struct{}

var (
	_ subject.Finder  = LibraryFinder{}
	_ subject.Stacked = LibraryFinder{}
	_ subject.Tabled  = LibraryFinder{}
)

var _ subject.Referring = LibraryFinder{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (LibraryFinder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "jar:"}}
}

func (LibraryFinder) Name() string { return LibraryName }

func (LibraryFinder) Present(report *hostreport.Report) bool { return len(report.JavaLibraries) > 0 }

// Judge classifies Bouncy Castle's algorithms part, on having ML-KEM's
// classes, and its TLS part, on what its TLS offers by default. The other
// parts (bcpkix, bcmail, ...) hold no algorithms of their own, and the
// other libraries found in archives have no rules yet.
func (LibraryFinder) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.JavaLibraries {
		l := &report.JavaLibraries[i]
		if len(l.Primitives) == 0 {
			continue
		}
		verdict := c.Classify(subject.ProtocolHost, l.Name, l.Primitives)
		f.Judge(javareport.PartJavaLibrary, javareport.LibraryItem(*l), verdict)
		f.NoteItem(javareport.LibraryItem(*l), verdict)
	}
}

// Stacks gives a part for each copy of Bouncy Castle's TLS code and each SSH library:
// whether it offers the post-quantum key exchange by default.
func (LibraryFinder) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, l := range report.JavaLibraries {
		if catalogue.IsJavaSSH(l.Name) {
			parts = append(parts, sshPart(report, l))
		}
		if !javareport.IsBouncyCastleTLS(l) {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "Bouncy Castle TLS", Version: l.Version, What: strings.TrimSpace("Bouncy Castle TLS "+l.Version) + " (" + javareport.LibraryPart(l) + ")",
			Path: javareport.LibraryPath(l)}, File: l.Archive}
		switch strings.Join(l.Primitives, "") {
		case catalogue.BouncyCastleTLSFirst:
			part.Ready("offers X25519MLKEM768 first by default")
		case catalogue.BouncyCastleTLSLater:
			part.Ready("offers X25519MLKEM768 by default, after the classical groups")
		case catalogue.BouncyCastleTLSWithout:
			part.NotReady("no X25519MLKEM768 in its TLS code (Bouncy Castle has it from 1.81)")
			if strings.Contains(javareport.LibraryPart(l), "fips") {
				part.Why = "the FIPS edition offers no ML-KEM group: bc-fips has no ML-KEM"
			}
		}
		parts = append(parts, part)
	}
	return parts
}

// sshPart gives the readiness part of an SSH library. Whether a running program uses it
// cannot be seen: it is Java that has the archive open.
func sshPart(report *hostreport.Report, l javareport.Library) subject.StackPart {
	part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerSSH, Name: l.Name, Version: l.Version,
		What: strings.TrimSpace(l.Name + " " + l.Version), Path: javareport.LibraryPath(l)}, File: l.Archive, Idle: subject.IdleNotKnown}
	switch offer, why := catalogue.JavaSSHOffer(l.Name, l.Version, l.FoundInFile, bouncyCastleBeside(report, l)); offer {
	case catalogue.OfferYes:
		part.Ready(why)
	case catalogue.OfferNo:
		part.NotReady(why)
	default:
		part.NotKnown(why)
	}
	return part
}

// bouncyCastleBeside gives the version of the Bouncy Castle that a library most likely runs
// with, the newest if there are several: one in the same archive, or in the same folder.
func bouncyCastleBeside(report *hostreport.Report, l javareport.Library) string {
	newest := ""
	for _, other := range report.JavaLibraries {
		near := other.Archive == l.Archive || other.Inside == "" && l.Inside == "" && folderOf(other.Archive) == folderOf(l.Archive)
		// The FIPS edition (bc-fips) has neither ML-KEM nor sntrup761.
		if other.Name != catalogue.BouncyCastle || javareport.LibraryPart(other) != "bcprov" || !near {
			continue
		}
		if numbers, ok := vercmp.Parse(other.Version); ok && (newest == "" || vercmp.AtLeast(other.Version, numbers...) && !vercmp.AtLeast(newest, numbers...)) {
			newest = other.Version
		}
	}
	return newest
}

// folderOf gives the folder a file is in, on any system.
func folderOf(file string) string { return file[:strings.LastIndexAny(file, `/\\`)+1] }

// Rows is what the libraries in Java archives add to the software tables.
func (f LibraryFinder) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance: f.compliance(report, v, d),
		Findings:   f.findingsShown(report),
		Others:     f.otherLibraries(report),
	}
}

// compliance gives the COMPLIANCE cell of each copy of Bouncy Castle's TLS code
// that has a verdict (the other libraries are not rows of the main table).
func (LibraryFinder) compliance(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, l := range report.JavaLibraries {
		if !javareport.IsBouncyCastleTLS(l) {
			continue
		}
		if cell := d.PolicyColumn(v.Of(javareport.PartJavaLibrary, javareport.LibraryItem(l)), nil); cell != "" {
			cells[javareport.LibraryPath(l)] = cell
		}
	}
	return cells
}

// findingsShown are all the libraries: the findings list leaves out each one
// that the table of libraries shows, in either of its tables.
func (LibraryFinder) findingsShown(report *hostreport.Report) []string {
	items := []string{}
	for _, l := range report.JavaLibraries {
		items = append(items, javareport.LibraryItem(l))
	}
	return items
}

// bouncyCastleParts says what each part of Bouncy Castle is. Only bcprov
// (and bc-fips) hold the algorithms; the other parts use them, so a part
// without "can do" is not missing anything.
var bouncyCastleParts = map[string]string{
	"bcprov":      "the algorithms",
	"bc-fips":     "the algorithms (FIPS build)",
	"bctls":       "TLS, with bcprov's algorithms",
	"bctls-fips":  "TLS, with bc-fips's algorithms",
	"bcpkix":      "certificates and signed messages, with bcprov's algorithms",
	"bcpkix-fips": "certificates and signed messages, with bc-fips's algorithms",
	"bcutil":      "shared code for the other parts",
	"bcpg":        "OpenPGP, with bcprov's algorithms",
	"bcmail":      "S/MIME email, with bcprov's algorithms",
	"bcjmail":     "S/MIME email, with bcprov's algorithms",
}

// otherLibraries gives a row of the table of other libraries for each library
// (the report leaves out Bouncy Castle's TLS part, which the main table shows).
func (LibraryFinder) otherLibraries(report *hostreport.Report) []subject.OtherLibrary {
	others := []subject.OtherLibrary{}
	for _, l := range report.JavaLibraries {
		about := "inside a Java archive"
		if part := bouncyCastleParts[javareport.LibraryPart(l)]; part != "" && l.Name == "Bouncy Castle" {
			about += "; " + part
		}
		if len(l.Capabilities) > 0 {
			about += "; can do: " + strings.Join(l.Capabilities, ", ")
		}
		// The part as well as the name: one library is often several
		// archives ("Bouncy Castle 1.80 (bcprov)", "... (bcpkix)").
		name := strings.TrimSpace(l.Name + " " + l.Version)
		if part := javareport.LibraryPart(l); part != "" && !strings.EqualFold(part, l.Name) {
			name += " (" + part + ")"
		}
		others = append(others, subject.OtherLibrary{
			Name: name, About: about, Where: javareport.LibraryPath(l),
			Part: javareport.PartJavaLibrary, Item: javareport.LibraryItem(l),
		})
	}
	return others
}

// AddToCBOM adds a component of type "library" for each library.
func (LibraryFinder) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, l := range report.JavaLibraries {
		where := l.Archive
		if l.Inside != "" {
			where += "!" + l.Inside
		}
		properties := []subject.Property{{Name: "clavesight:archive", Value: where}, {Name: "clavesight:identified-by", Value: l.IdentifiedBy}}
		if l.Artifact != "" {
			properties = append(properties, subject.Property{Name: "clavesight:artifact", Value: l.Artifact})
		}
		if l.Package != nil {
			properties = append(properties, subject.Property{Name: "clavesight:package", Value: l.Package.Name + " " + l.Package.Version})
		}
		for _, capability := range l.Capabilities {
			properties = append(properties, subject.Property{Name: "clavesight:capability", Value: capability})
		}
		version := l.Version
		if version == "" {
			version = "unknown"
		}
		// One archive can have several libraries packed into it, often all of
		// unknown version, so the name is part of the reference: components
		// with the same one would be taken for one.
		b.AddApplication(subject.ApplicationComponent{
			Ref: "jar:" + where + "#" + l.Name + "@" + version, Name: l.Name, Version: l.Version, PURL: l.PURL,
			Library: true, Properties: properties,
		})
	}
}
