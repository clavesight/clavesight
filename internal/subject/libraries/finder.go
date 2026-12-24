// Package libraries is the cryptography libraries as a finder (see
// subject.Finder): OpenSSL, LibreSSL, GnuTLS, NSS, libssh, wolfSSL and the
// rest, whether found in the system's library folders or by the disk search
// (in a bundled copy, built into a program, or an SSH client with its own
// cryptography).
//
// What it does so far is the part every finder has downstream of the search:
// judging, the rows of the TLS AND SSH SOFTWARE table and of the table of
// other libraries, the CBOM components and what each provides, and the files
// the scan watches. Finding them (package libfiles, driven by the disk
// search), the readiness parts and the linking analysis are still done by
// the scan itself.
package libraries

import (
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the finder's name.
const Name = "library"

// Finder is the cryptography libraries as a finder. It holds nothing.
type Finder struct{}

var (
	_ subject.Finder    = Finder{}
	_ subject.Tabled    = Finder{}
	_ subject.Providing = Finder{}
)

var _ subject.Referring = Finder{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (Finder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "library:"}}
}

var _ subject.Replacing = Finder{}

// replacedStacks are the TLS and SSH libraries, by the start of their file
// names.
var replacedStacks = map[string]struct{ name, protocol string }{
	"libcrypto.": {"OpenSSL", "TLS"},
	"libgnutls.": {"GnuTLS", "TLS"},
	"libnss3.":   {"NSS", "TLS"},
	"libssh.":    {"libssh", "SSH"},
}

// ReplacedStack says which TLS or SSH library a file name is
// (subject.Replacing).
func (Finder) ReplacedStack(fileName string) (name, protocol string, ok bool) {
	for prefix, library := range replacedStacks {
		if strings.HasPrefix(fileName, prefix) {
			return library.name, library.protocol, true
		}
	}
	return "", "", false
}

func (Finder) Name() string { return Name }

func (Finder) Present(report *hostreport.Report) bool { return len(report.Libraries) > 0 }

// Wants says no: the disk search still looks for libraries itself (see the
// package comment).
func (Finder) Wants(string, fs.DirEntry) bool { return false }

// Recognise is never asked: Wants says no.
func (Finder) Recognise(*hostreport.Report, string, string, subject.Found) bool { return false }

// Files are the libraries' paths, which the search tells containers and
// running programs about.
func (Finder) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, l := range report.Libraries {
		if l.Path != "" {
			paths = append(paths, l.Path)
		}
	}
	return paths
}

var _ subject.Folders = Finder{}

// Folders are the Erlangs whose TLS was found: anything in one that a running
// program uses means that Erlang is running (see erlangStacks).
func (Finder) Folders(report *hostreport.Report) []string {
	folders := []string{}
	for _, l := range report.Libraries {
		if l.Name == catalogue.ErlangTLS {
			folders = append(folders, libfiles.ErlangFolder(l.Path))
		}
	}
	return folders
}

// Judge classifies the libraries. Only those with primitives are
// classified: for the others (GnuTLS, NSS and so on) the built-in policy has
// no version rules yet, and saying "not covered" for each would only be
// noise.
func (Finder) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.Libraries {
		library := &report.Libraries[i]
		if len(library.Primitives) == 0 {
			continue
		}
		primitives := library.Primitives
		if slices.Contains(primitives, catalogue.SSHClientPQ) {
			// The rule for SSH clients goes by what they have in general. One
			// that has only a key exchange the policy file does not trust is
			// judged by that instead.
			if own := catalogue.SSHKeyExchangesOf(library.Capabilities); !report.Trust.HasKEM(own) {
				primitives = own
			}
		}
		verdict := c.Classify(subject.ProtocolHost, library.Name, primitives)
		f.Judge(softwarereport.PartLibrary, library.Path, verdict)
		f.NoteItem(softwarereport.LibraryItem(*library), verdict)
	}
}

// Rows is what the libraries add to the software tables.
func (f Finder) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance:     f.compliance(report, v, d),
		Findings:       f.findingsShown(report),
		NotFromPackage: f.notFromPackage(report),
		Others:         f.otherLibraries(report),
	}
}

// compliance gives each library's COMPLIANCE cell: its verdict.
func (Finder) compliance(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, l := range report.Libraries {
		cells[l.Path] = d.PolicyColumn(v.Of(softwarereport.PartLibrary, l.Path), nil)
	}
	return cells
}

// findingsShown are all the libraries: the findings list leaves out each one,
// as its row or its line in the table of other libraries says the same.
func (Finder) findingsShown(report *hostreport.Report) []string {
	items := []string{}
	for _, l := range report.Libraries {
		items = append(items, softwarereport.LibraryItem(l))
	}
	return items
}

// notFromPackage gives the libraries no package owns.
func (Finder) notFromPackage(report *hostreport.Report) []string {
	paths := []string{}
	for _, l := range report.Libraries {
		if l.NotFromPackage {
			paths = append(paths, l.Path)
		}
	}
	return paths
}

// title is a library's name and version, as the tables show it.
func title(l softwarereport.Library) string {
	return strings.TrimSpace(l.Name + " " + l.UpstreamVersion)
}

// otherLibraries gives a line of the table of other libraries for each
// library. The report leaves out those the readiness answers count, which
// have a row in the main table.
func (Finder) otherLibraries(report *hostreport.Report) []subject.OtherLibrary {
	others := []subject.OtherLibrary{}
	for _, l := range report.Libraries {
		about := []string{}
		if l.Description != "" {
			about = append(about, l.Description)
		}
		if len(l.Capabilities) > 0 {
			about = append(about, "can do: "+strings.Join(l.Capabilities, ", "))
		}
		if len(about) == 0 {
			about = append(about, purpose(l.Name))
		}
		if l.TLSUnused {
			about = []string{"the programs that need it use its cryptography, not its TLS"}
		}
		if len(l.OtherPaths) > 0 {
			about = append(about, "the file has other names too (see the JSON report)")
		}
		others = append(others, subject.OtherLibrary{
			Name: title(l), About: strings.Join(about, "; "), Where: l.Path,
			Part: softwarereport.PartLibrary, Item: l.Path,
		})
	}
	return others
}

// purpose says what a library not counted in the answers is, when nothing
// more is known about it.
func purpose(name string) string {
	switch {
	case name == "Nettle":
		return "algorithms used by GnuTLS"
	case name == "liboqs":
		return "post-quantum algorithms, for other libraries to use"
	case strings.HasPrefix(name, "OpenSSL") && strings.HasSuffix(name, " provider"):
		return "algorithms loaded into OpenSSL"
	}
	return "a cryptography library"
}

// ref is the library's reference in the CBOM. It includes the package
// version where there is one, since that is the more exact (RHEL changes
// the package without changing the upstream version).
func ref(l softwarereport.Library) string {
	version := l.UpstreamVersion
	if l.Package != nil {
		version = l.Package.Version
	}
	if version == "" {
		version = "unknown"
	}
	return "library:" + l.Path + "@" + version
}

// linkedByText is how many programs and modules need a library, with the
// first ten: "3 programs or modules: /usr/bin/curl, ...". A popular library
// can have hundreds, so the full list is left to the JSON report.
func linkedByText(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	shown := paths
	if len(shown) > 10 {
		shown = shown[:10]
	}
	text := strconv.Itoa(len(paths)) + " programs or modules: " + strings.Join(shown, ", ")
	if len(paths) > len(shown) {
		text += ", ..."
	}
	return text
}

// AddToCBOM adds a component of type "library" for each library.
func (Finder) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, l := range report.Libraries {
		properties := []subject.Property{{Name: "clavesight:path", Value: l.Path}, {Name: "clavesight:found-by", Value: l.FoundBy}}
		for _, path := range l.OtherPaths {
			properties = append(properties, subject.Property{Name: "clavesight:other-path", Value: path})
		}
		purl := ""
		if l.Package != nil {
			purl = l.Package.PURL
			properties = append(properties, subject.Property{Name: "clavesight:package", Value: l.Package.Name + " " + l.Package.Version})
		}
		for _, capability := range l.Capabilities {
			properties = append(properties, subject.Property{Name: "clavesight:capability", Value: capability})
		}
		if len(l.Primitives) > 0 {
			properties = append(properties, subject.Property{Name: "clavesight:primitives", Value: strings.Join(l.Primitives, ", ")})
		}
		if text := linkedByText(l.LinkedBy); text != "" {
			properties = append(properties, subject.Property{Name: "clavesight:linked-by", Value: text})
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: ref(l), Name: l.Name, Version: l.UpstreamVersion, PURL: purl, Library: true,
			Description: l.Description, Properties: properties,
		})
	}
}

// Provides links each library that implements a post-quantum key exchange
// to that algorithm's component. It says what the library can do, not
// whether the machine lets it (that is the readiness report's job).
func (Finder) Provides(report *hostreport.Report, b subject.CBOM) {
	for _, l := range report.Libraries {
		if !slices.Contains(l.Capabilities, catalogue.MLKEM) || withoutTLS(l) {
			continue
		}
		switch l.Name {
		case "OpenSSL", "LibreSSL", "GnuTLS", "NSS", "AWS-LC", catalogue.ErlangTLS:
			b.ProvidesPostQuantumTLS(ref(l))
		case "libssh":
			b.ProvidesPostQuantumSSH(ref(l))
		}
	}
}
