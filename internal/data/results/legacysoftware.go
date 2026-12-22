package results

// Up to format 3 a record said what each piece of software could do, by the
// rules of the version that saved it, and not what that was worked out from.
// This file goes back to what must have been seen, so that this version's
// rules (package catalogue) can be applied to it.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// legacySoftware has the software's fields that have since gone. Each list was
// read from the same JSON as the report's own.
type legacySoftware struct {
	Libraries     []legacyAbilities `json:"libraries"`
	Java          []legacyAbilities `json:"java"`
	JavaLibraries []legacyAbilities `json:"java_libraries"`
	GoPrograms    []legacyAbilities `json:"go_programs"`
	Running       struct {
		Replaced []legacyAbilities `json:"replaced"`
	} `json:"running"`
}

// legacyAbilities is what a piece of software was said to be able to do.
type legacyAbilities struct {
	Capabilities []string `json:"capabilities"`
	Primitives   []string `json:"primitives"`
	Note         string   `json:"capabilities_note"` // a Java's
}

func (l *legacySoftware) convert(host *hostreport.Report) {
	for i, was := range l.Libraries[:min(len(l.Libraries), len(host.Libraries))] {
		library := &host.Libraries[i]
		library.LibraryEvidence = was.evidence(library.Name, library.UpstreamVersion, library.Description)
	}
	if host.Running != nil {
		for i, was := range l.Running.Replaced[:min(len(l.Running.Replaced), len(host.Running.Replaced))] {
			old := &host.Running.Replaced[i]
			old.LibraryEvidence = was.evidence(old.Name, old.Version, "")
		}
	}
	for i, was := range l.Java[:min(len(l.Java), len(host.Java))] {
		was.java(&host.Java[i])
	}
	for i, was := range l.JavaLibraries[:min(len(l.JavaLibraries), len(host.JavaLibraries))] {
		host.JavaLibraries[i].FoundInFile = was.archive()
	}
	for i, was := range l.GoPrograms[:min(len(l.GoPrograms), len(host.GoPrograms))] {
		was.goProgram(&host.GoPrograms[i])
	}
}

// evidence gives what must have been seen in a library's file.
func (l legacyAbilities) evidence(name, version, description string) softwarereport.LibraryEvidence {
	seen := softwarereport.LibraryEvidence{LookedFor: []string{}, FoundInFile: []string{}, BuiltWith: []string{}}
	switch name {
	case catalogue.Rustls:
		// "built into a Rust program, with aws-lc-rs 1.13.1", or "..., with
		// both ring and aws-lc-rs".
		_, provider, _ := strings.Cut(description, ", with ")
		switch {
		case strings.HasPrefix(provider, "both "):
			seen.BuiltWith = []string{catalogue.AWSLC, catalogue.Ring}
		case strings.HasPrefix(provider, catalogue.AWSLC), strings.HasPrefix(provider, catalogue.Ring):
			seen.BuiltWith = []string{provider}
		}
		// A rustls too old to have ML-KEM of its own had it from the crate.
		if slices.Contains(l.Capabilities, catalogue.MLKEM) && !vercmp.AtLeast(version, 0, 23, 22) {
			seen.BuiltWith = append(seen.BuiltWith, catalogue.RustlsPostQuantum)
		}
	case catalogue.OpenSSH:
		// Microsoft's build had none where others of its version have.
		if len(l.Capabilities) == 0 && vercmp.AtLeast(version, 9) {
			seen.BuiltWith = []string{catalogue.OpenSSHForWindows}
		}
	default:
		// A library with no primitive was not asked, or nothing was known.
		if len(l.Primitives) == 0 && len(l.Capabilities) == 0 {
			break
		}
		for _, algorithm := range catalogue.InFile(name) {
			seen.LookedFor = append(seen.LookedFor, algorithm)
			if slices.Contains(l.Capabilities, algorithm) {
				seen.FoundInFile = append(seen.FoundInFile, algorithm)
			}
		}
	}
	return seen
}

// java gives what was seen of a Java installation: whether its files had the
// post-quantum group, which only shows where it overruled the version, and
// whether it had only the NSS FIPS module's cryptography.
func (l legacyAbilities) java(j *javareport.Installation) {
	has := func(primitive string) bool { return slices.Contains(l.Primitives, primitive) }
	j.NSSFIPSOnly = has("Java-FIPS-no-post-quantum")
	can, _ := catalogue.Java(catalogue.JavaEvidence{Vendor: j.Vendor, Version: j.Version})
	switch byVersion := can.Can(catalogue.JavaTLSMLKEM); {
	case has("Java-TLS-ML-KEM-backported"),
		!byVersion && has("Java-TLS-ML-KEM-disabled"),
		!byVersion && slices.Contains(l.Capabilities, catalogue.JavaTLSMLKEM):
		j.HybridGroupInFiles = scalar.Yes
	case strings.HasSuffix(l.Note, "is not in this Java's TLS code"),
		byVersion && has("Java-TLS-ML-KEM-disabled") && !refusesHybrid(j.TLSDisabledAlgorithms):
		j.HybridGroupInFiles = scalar.No
	}
}

// refusesHybrid says whether a Java's own settings are why it had no
// post-quantum group, rather than its files.
func refusesHybrid(disabled []string) bool {
	return slices.ContainsFunc(disabled, func(entry string) bool { return strings.EqualFold(entry, catalogue.HybridGroup) })
}

// archive gives what the class files of a library in a Java archive held.
func (l legacyAbilities) archive() []string {
	found := []string{}
	for _, capability := range l.Capabilities {
		switch capability {
		case catalogue.HybridGroup + " in TLS (offered after the classical groups)":
			found = append(found, catalogue.HybridGroup)
		case catalogue.HybridGroup + " in TLS (offered first)":
			found = append(found, catalogue.HybridGroup, catalogue.ArchiveHybridFirst)
		default:
			found = append(found, capability)
		}
	}
	return found
}

// goProgram gives which FIPS module a Go program was built with. What its TLS
// does follows from its version and settings, which the record has.
func (l legacyAbilities) goProgram(g *goreport.Program) {
	for _, capability := range l.Capabilities {
		if module, found := strings.CutPrefix(capability, "Go FIPS 140-3 module ("); found {
			g.FIPSModule = strings.TrimSuffix(module, ")")
		}
		g.BoringCrypto = g.BoringCrypto || strings.HasPrefix(capability, "BoringCrypto")
	}
}
