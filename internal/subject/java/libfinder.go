package java

// The libraries inside Java archives as a finder (see subject.Finder): the
// disk search offers every .jar, .war and .ear file, and each cryptography
// library found inside (Bouncy Castle and the like) becomes an item of the
// machine's inventory. Bouncy Castle's TLS part is a row of the TLS AND SSH
// SOFTWARE table, with a readiness answer; every other library is a row of
// the table of other libraries.

import (
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// LibraryName is the finder's name.
const LibraryName = "java-library"

// LibraryFinder is the libraries inside Java archives as a finder. It holds
// nothing.
type LibraryFinder struct{}

var (
	_ subject.Finder  = LibraryFinder{}
	_ subject.Owned   = LibraryFinder{}
	_ subject.Stacked = LibraryFinder{}
	_ subject.Tabled  = LibraryFinder{}
	_ subject.Listed  = LibraryFinder{}
)

var _ subject.Referring = LibraryFinder{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (LibraryFinder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "jar:"}}
}

func (LibraryFinder) Name() string { return LibraryName }

func (LibraryFinder) Present(report *hostreport.Report) bool { return len(report.JavaLibraries) > 0 }

// Wants says whether a file is a Java archive, by its name.
func (LibraryFinder) Wants(path string, entry fs.DirEntry) bool { return IsArchive(entry.Name()) }

// Recognise lists the libraries inside an archive. An archive that cannot
// be read (damaged, or not really an archive) is counted and taken, so the
// search does not look at it further; one that can be read is not taken,
// as the file may still be something else too. One read only in part (too
// much packed inside it) is counted too, and what was found in it is kept.
func (LibraryFinder) Recognise(report *hostreport.Report, path, full string, found subject.Found) bool {
	libraries, err := ScanArchive(path, full)
	switch {
	case errors.Is(err, ErrReadInPart):
		found.Unreadable()
	case err != nil:
		found.Unreadable()
		return true
	}
	for _, l := range libraries {
		report.JavaLibraries = append(report.JavaLibraries, libraryFrom(l))
	}
	return false
}

// libraryFrom turns a library found in an archive into the report's form.
func libraryFrom(l ArchiveLibrary) hostreport.JavaLibrary {
	library := hostreport.JavaLibrary{
		Name: l.Name, Artifact: l.Artifact, Version: l.Version, Group: l.Group, MavenArtifact: l.MavenArtifact,
		Archive: l.Archive, Inside: l.Inside, IdentifiedBy: l.IdentifiedBy, Capabilities: l.Capabilities,
	}
	if library.Capabilities == nil {
		library.Capabilities = []string{} // so the JSON shows [] rather than null
	}
	if l.Group != "" && l.MavenArtifact != "" && l.Version != "" {
		library.PURL = "pkg:maven/" + l.Group + "/" + l.MavenArtifact + "@" + l.Version
	}
	return library
}

// Files are the archives and the places of the libraries inside them.
func (LibraryFinder) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, l := range report.JavaLibraries {
		paths = append(paths, l.Archive, hostreport.JavaLibraryPath(l))
	}
	return paths
}

// Paths are the archives, each once: the package manager is asked who owns
// the archive, which is the same for every library inside it.
func (LibraryFinder) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, l := range report.JavaLibraries {
		if !slices.Contains(paths, l.Archive) {
			paths = append(paths, l.Archive)
		}
	}
	return paths
}

// SetPackage records the package that owns an archive, on every library
// inside it.
func (LibraryFinder) SetPackage(report *hostreport.Report, path string, p *hostreport.Package) {
	for i := range report.JavaLibraries {
		if report.JavaLibraries[i].Archive == path {
			report.JavaLibraries[i].Package = p
		}
	}
}

// Judge classifies Bouncy Castle's algorithms part, on having ML-KEM's
// classes, and its TLS part, on what its TLS offers by default. The other
// parts (bcpkix, bcmail, ...) hold no algorithms of their own, and the
// other libraries found in archives have no rules yet.
func (LibraryFinder) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.JavaLibraries {
		l := &report.JavaLibraries[i]
		var primitive string
		switch part := hostreport.JavaLibraryPart(*l); {
		case hostreport.IsBouncyCastleTLS(*l):
			primitive = hostreport.BouncyCastleTLSPrimitive(*l)
		case l.Name != "Bouncy Castle" || (part != "bcprov" && part != "bc-fips"):
			continue
		case slices.Contains(l.Capabilities, "ML-KEM"):
			primitive = hostreport.PrimitiveBouncyCastlePQ
		default:
			primitive = hostreport.PrimitiveBouncyCastleNoPQ
		}
		verdict := c.Classify(subject.ProtocolHost, l.Name, []string{primitive})
		f.Judge(hostreport.PartJavaLibrary, hostreport.JavaLibraryItem(*l), verdict)
		f.NoteItem(hostreport.JavaLibraryItem(*l), verdict)
	}
}

// Stacks gives a part for each copy of Bouncy Castle's TLS code: whether it
// offers the post-quantum key exchange by default.
func (LibraryFinder) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, l := range report.JavaLibraries {
		if !hostreport.IsBouncyCastleTLS(l) {
			continue
		}
		part := subject.StackPart{PQPart: hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: "Bouncy Castle TLS", Version: l.Version, What: strings.TrimSpace("Bouncy Castle TLS "+l.Version) + " (" + hostreport.JavaLibraryPart(l) + ")",
			Path: hostreport.JavaLibraryPath(l)}, File: l.Archive}
		switch hostreport.BouncyCastleTLSPrimitive(l) {
		case hostreport.PrimitiveBCTLSFirst:
			part.Ready("offers X25519MLKEM768 first by default")
		case hostreport.PrimitiveBCTLSLater:
			part.Ready("offers X25519MLKEM768 by default, after the classical groups")
		case hostreport.PrimitiveBCTLSWithout:
			part.NotReady("no X25519MLKEM768 in its TLS code (Bouncy Castle has it from 1.81)")
			if strings.Contains(hostreport.JavaLibraryPart(l), "fips") {
				part.Why = "the FIPS edition offers no ML-KEM group: bc-fips has no ML-KEM"
			}
		}
		parts = append(parts, part)
	}
	return parts
}

// Cells gives the COMPLIANCE cell of each copy of Bouncy Castle's TLS code
// that has a verdict (the other libraries are not rows of the main table).
func (LibraryFinder) Cells(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, l := range report.JavaLibraries {
		if !hostreport.IsBouncyCastleTLS(l) {
			continue
		}
		if cell := d.PolicyColumn(v.Of(hostreport.PartJavaLibrary, hostreport.JavaLibraryItem(l)), nil); cell != "" {
			cells[hostreport.JavaLibraryPath(l)] = cell
		}
	}
	return cells
}

// TableItems are all the libraries: the findings list leaves out each one
// that the table of libraries shows, in either of its tables.
func (LibraryFinder) TableItems(report *hostreport.Report) []string {
	items := []string{}
	for _, l := range report.JavaLibraries {
		items = append(items, hostreport.JavaLibraryItem(l))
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

// Others gives a row of the table of other libraries for each library that
// is not Bouncy Castle's TLS part (which the main table shows).
func (LibraryFinder) Others(report *hostreport.Report, counted map[string]bool) []subject.OtherLibrary {
	others := []subject.OtherLibrary{}
	for _, l := range report.JavaLibraries {
		if counted[hostreport.JavaLibraryPath(l)] {
			continue
		}
		about := "inside a Java archive"
		if part := bouncyCastleParts[hostreport.JavaLibraryPart(l)]; part != "" && l.Name == "Bouncy Castle" {
			about += "; " + part
		}
		if len(l.Capabilities) > 0 {
			about += "; can do: " + strings.Join(l.Capabilities, ", ")
		}
		// The part as well as the name: one library is often several
		// archives ("Bouncy Castle 1.80 (bcprov)", "... (bcpkix)").
		name := strings.TrimSpace(l.Name + " " + l.Version)
		if part := hostreport.JavaLibraryPart(l); part != "" && !strings.EqualFold(part, l.Name) {
			name += " (" + part + ")"
		}
		others = append(others, subject.OtherLibrary{
			Name: name, About: about, Where: hostreport.JavaLibraryPath(l),
			Part: hostreport.PartJavaLibrary, Item: hostreport.JavaLibraryItem(l),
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
		b.AddApplication(subject.ApplicationComponent{
			Ref: "jar:" + where + "@" + version, Name: l.Name, Version: l.Version, PURL: l.PURL,
			Library: true, Properties: properties,
		})
	}
}
