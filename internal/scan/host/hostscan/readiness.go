package hostscan

// This file works out the post-quantum readiness summary: can this
// machine's TLS stacks negotiate ML-KEM, and can its SSH offer a
// post-quantum key exchange? The answer is "yes" (every part can),
// "partly" (some can), "no" (none can: some certainly not, the rest not
// known) or "unknown" (nothing known either way).
//
// It is built from the report alone (Assess), never from the machine or
// from the policy's classifications, so a saved result gives the same
// answer anywhere, a later version's better rules reach old results, and a
// policy file cannot change it. Each part says why it can or cannot. The
// parts come from the finders and subjects that know their kind (the
// libraries' in package subject/libraries, which takes the crypto policy and
// FIPS mode into account); this file gathers them, with the Java
// installations', and works out the answers.

import (
	"github.com/clavesight/clavesight/internal/subject"
	libsubject "github.com/clavesight/clavesight/internal/subject/libraries"
	"github.com/clavesight/clavesight/internal/subject/list"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/java"
)

// readinessPart is one part of the readiness answer while
// summariseReadiness works it out: the report's part, and the file whose
// use (seen by markUse, inuse.go) means the part is in use. The report
// keeps only the part.
type readinessPart struct {
	hostreport.PQPart
	usedFile   string // the file whose use means the part is used
	usedFolder bool   // usedFile is a folder: any file in it counts
}

// reportParts gives the report's parts of readiness parts.
func reportParts(parts []readinessPart) []hostreport.PQPart {
	plain := make([]hostreport.PQPart, 0, len(parts))
	for _, part := range parts {
		plain = append(plain, part.PQPart)
	}
	return plain
}

// AssessSaved works out the readiness of a report read from a results
// file, with this version's rules. A report saved by an earlier version
// has no facts to do it from and keeps the answer it was saved with.
func AssessSaved(report *hostreport.Report) {
	if report.ReadinessFacts != nil {
		report.PQReadiness = Assess(report)
	}
}

// Assess works out the readiness summary from a report.
func Assess(report *hostreport.Report) *hostreport.PQReadiness {
	r := &hostreport.PQReadiness{}
	// The parts are gathered with the files that tell whether they are
	// used, until applyUse has looked.
	var parts []readinessPart
	// The finders that come first: the libraries.
	for _, finder := range list.Finders() {
		if _, leading := finder.(subject.Leading); leading {
			parts = append(parts, finderParts(finder, report)...)
		}
	}

	for _, j := range report.Java {
		part := readinessPart{PQPart: hostreport.PQPart{Protocol: "TLS", What: hostreport.VersionText("Java", j.Version), Path: j.Path}, usedFile: j.Path, usedFolder: true}
		switch {
		case slices.Contains(j.Capabilities, java.CapabilityTLSMLKEM):
			part.PostQuantum, part.Why = hostreport.ReadyYes, "TLS offers X25519MLKEM768"
		case slices.Contains(j.Capabilities, java.CapabilityTLSMLKEMBackport):
			part.PostQuantum, part.Why = hostreport.ReadyUnknown, "X25519MLKEM768 backported into this Java; whether it is on by default is not known"
		case j.CapabilitiesNote != "":
			part.PostQuantum, part.Why = hostreport.ReadyNo, j.CapabilitiesNote
		default:
			part.PostQuantum, part.Why = hostreport.ReadyNo, "no X25519MLKEM768 before Java 27 (going by the version: the Java's files could not be searched)"
		}
		parts = append(parts, part)
	}

	for _, finder := range list.Finders() { // the other finders: Bouncy Castle in Java archives, .NET Framework programs, Go programs
		if _, leading := finder.(subject.Leading); !leading {
			parts = append(parts, finderParts(finder, report)...)
		}
	}

	for _, s := range list.Hosts() { // the subjects collected early (SChannel, the .NET Framework, WinHTTP), where their parts always were
		if _, prior := s.(subject.Prior); prior {
			parts = append(parts, stackParts(s, report)...)
		}
	}

	// SSH: the OpenSSH server and client (the subjects whose parts count
	// with the stacks), and libssh.
	for _, s := range list.Hosts() {
		if _, prior := s.(subject.Prior); !prior {
			parts = append(parts, stackParts(s, report)...)
		}
	}
	// What comes after the machine's other SSH parts: libssh.
	for _, finder := range list.Finders() {
		if trailing, ok := finder.(subject.Trailing); ok {
			for _, part := range trailing.TrailingStacks(report) {
				parts = append(parts, readinessPart{PQPart: part.PQPart, usedFile: part.File, usedFolder: part.Folder})
			}
		}
	}

	r.Parts = applyUse(report, parts) // inuse.go
	complete := report.Running != nil && report.Running.Complete
	r.TLS = overall(r.Parts, "TLS", complete)
	r.SSH = overall(r.Parts, "SSH", complete)
	for _, s := range list.Hosts() { // the subjects: disk encryption, VPN settings
		if s.Present(report) {
			r.Parts = append(r.Parts, s.Readiness(report)...)
			if protocol := s.ReadinessProtocol(); protocol != "" {
				r.SetAnswer(protocol, overall(r.Parts, protocol, false))
			}
		}
	}
	if len(report.Certificates) > 0 {
		r.Parts = append(r.Parts, certificateParts(report.Certificates)...)
		r.Certificates = overall(r.Parts, "Certificate", false)
	}
	for i := range r.Parts {
		part := &r.Parts[i]
		if is := containerOf(report.ContainerFolders, part.Path); is != "" {
			part.In = is // not for a certificate in a running container, which has its own
		}
	}
	if report.ReadinessFacts != nil {
		r.Images = imageAnswers(r.Parts, report.ReadinessFacts.Images)
	}
	return r
}

// containerOf says which container or image a path is in, "" for none: the
// innermost of the report's container folders that holds it.
func containerOf(folders []hostreport.ContainerFolder, path string) string {
	is, longest := "", 0
	for _, f := range folders {
		if len(f.Folder) > longest && strings.HasPrefix(path, f.Folder+"/") {
			is, longest = f.Is, len(f.Folder)
		}
	}
	return is
}

// imageAnswers judges each image on the parts a container made from it
// would see.
func imageAnswers(parts []hostreport.PQPart, images []hostreport.ContainerImage) []hostreport.ImageReadiness {
	result := []hostreport.ImageReadiness{}
	for _, image := range images {
		own := []hostreport.PQPart{}
		for _, folder := range image.Layers {
			for _, part := range parts {
				inside, found := strings.CutPrefix(part.Path, folder+"/")
				if !found || slices.Contains(image.Hidden, part.Path) {
					continue
				}
				part.Path, part.In = "/"+inside, ""
				// Within its image it is not "bundled": it may well be the
				// image's own system library.
				part.What = strings.TrimSuffix(part.What, libsubject.BundledMark)
				own = append(own, part)
			}
		}
		// A container with no TLS or SSH files of its own says nothing.
		if len(own) == 0 && strings.HasSuffix(image.Name, "(its own files)") {
			continue
		}
		result = append(result, hostreport.ImageReadiness{Name: image.Name, Parts: own,
			TLS: overall(own, "TLS", false), SSH: overall(own, "SSH", false)})
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// overall turns the parts of one protocol into the machine's answer.
//
// If every running program was seen (complete) and some part of this
// protocol is in use, parts not seen in use do not count: an old library
// left on the disk, that nothing runs and no program needs, does not spoil
// the answer of a machine whose software is ready. A library that programs
// on the disk need ("linked") counts, as they can be started at any time.
// Otherwise every part counts.
func overall(parts []hostreport.PQPart, protocol string, complete bool) string {
	someInUse := slices.ContainsFunc(parts, func(p hostreport.PQPart) bool {
		return p.Protocol == protocol && (p.Use == hostreport.UseListening || p.Use == hostreport.UseRunning || p.Use == hostreport.UseLinked)
	})
	yes, no, unknown := 0, 0, 0
	for _, part := range parts {
		if part.Protocol != protocol || (complete && someInUse && part.Use == hostreport.UseNotSeen) {
			continue
		}
		switch part.PostQuantum {
		case hostreport.ReadyYes:
			yes++
		case hostreport.ReadyNo:
			no++
		default:
			unknown++
		}
	}
	switch {
	case yes+no+unknown == 0:
		return hostreport.ReadyNone
	case yes > 0 && no == 0 && unknown == 0:
		return hostreport.ReadyYes
	case yes > 0:
		return hostreport.ReadyPartly
	case no > 0:
		return hostreport.ReadyNo // none ready, and some certainly not
	}
	return hostreport.ReadyUnknown
}

// stackParts gives the readiness parts of a host subject that is Stacked
// (none for one that is not).
func stackParts(s subject.Host, report *hostreport.Report) []readinessPart {
	stacked, ok := s.(subject.Stacked)
	if !ok {
		return nil
	}
	parts := []readinessPart{}
	for _, part := range stacked.Stacks(report) {
		parts = append(parts, readinessPart{PQPart: part.PQPart, usedFile: part.File, usedFolder: part.Folder})
	}
	return parts
}

// finderParts gives the readiness parts of a finder that is Stacked (none for
// one that is not).
func finderParts(finder subject.Finder, report *hostreport.Report) []readinessPart {
	stacked, ok := finder.(subject.Stacked)
	if !ok {
		return nil
	}
	parts := []readinessPart{}
	for _, part := range stacked.Stacks(report) {
		parts = append(parts, readinessPart{PQPart: part.PQPart, usedFile: part.File, usedFolder: part.Folder})
	}
	return parts
}
