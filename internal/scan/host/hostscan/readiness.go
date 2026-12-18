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
	"github.com/clavesight/clavesight/internal/subject/list"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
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
	// The entries' own answers first, as the parts below repeat them.
	for _, s := range list.All().Hosts {
		if answering, ok := s.(subject.Answering); ok {
			answering.AnswerEntries(report)
		}
	}
	// The parts are gathered with the files that tell whether they are
	// used, until applyUse has looked.
	var parts []readinessPart
	for _, finder := range list.All().Finders { // the finders: the libraries, the Java installations, Bouncy Castle in Java archives, .NET Framework programs, Go programs
		parts = append(parts, finderParts(finder, report)...)
	}

	// The subjects whose parts count with the stacks (SChannel, the .NET
	// Framework, WinHTTP, the OpenSSH server and client), in the order of
	// the list.
	for _, s := range list.All().Hosts {
		parts = append(parts, stackParts(s, report)...)
	}
	// What comes after the machine's other SSH parts: libssh.
	for _, finder := range list.All().Finders {
		if trailing, ok := finder.(subject.Trailing); ok {
			for _, part := range trailing.TrailingStacks(report) {
				parts = append(parts, readinessPart{PQPart: part.PQPart, usedFile: part.File, usedFolder: part.Folder})
			}
		}
	}

	r.Parts = applyUse(report, parts) // inuse.go
	// The parts that depend on those (a listening service's, on the library
	// it uses).
	for _, s := range list.All().Hosts {
		if concluding, ok := s.(subject.Concluding); ok {
			r.Parts = append(r.Parts, concluding.Conclude(report, r.Parts)...)
		}
	}
	complete := report.Running != nil && report.Running.Complete
	// The answers judged from the stacks found (TLS and SSH), before those
	// of the subjects below.
	for _, answer := range list.All().HarvestNowAnswers() {
		if answer.FromStacks {
			r.SetAnswer(answer.Protocol, overall(r.Parts, answer.Protocol, complete))
		}
	}
	// The subjects that give parts of their own (disk encryption) or with
	// the stacks' (VPN), and their answers. An answer is given for a subject
	// whose facts were found, or whose parts the stacks hold (VPN software
	// with no settings), not for a machine with neither.
	for _, s := range list.All().Hosts {
		if s.Present(report) {
			r.Parts = append(r.Parts, s.Readiness(report)...)
		}
		if answer := s.ReadinessAnswer(); answer.Protocol != "" && !answer.FromStacks {
			if value := overall(r.Parts, answer.Protocol, complete); s.Present(report) || value != hostreport.ReadyNone {
				r.SetAnswer(answer.Protocol, value)
			}
		}
	}
	for i := range r.Parts {
		part := &r.Parts[i]
		if is := containerOf(report.ContainerFolders, part.Path); is != "" {
			part.In = is // not for a certificate in a running container, which has its own
		}
	}
	r.Fixes = fixes(r.Parts, complete)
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
				part.What = strings.TrimSuffix(part.What, hostreport.BundledMark)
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
	yes, no, unknown := 0, 0, 0
	for _, part := range counted(parts, protocol, complete) {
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

// counted gives the parts of one protocol that count towards its answer
// (see overall).
func counted(parts []hostreport.PQPart, protocol string, complete bool) []hostreport.PQPart {
	someInUse := slices.ContainsFunc(parts, func(p hostreport.PQPart) bool {
		return p.Protocol == protocol && (p.Use == hostreport.UseListening || p.Use == hostreport.UseRunning || p.Use == hostreport.UseLinked)
	})
	result := []hostreport.PQPart{}
	for _, part := range parts {
		if part.Protocol == protocol && !(complete && someInUse && part.Use == hostreport.UseNotSeen) {
			result = append(result, part)
		}
	}
	return result
}

// fixes gathers the kinds of change the parts that are not ready need, of
// the parts that count towards "harvest now, decrypt later" (see
// subject.Set.HarvestNowAnswers). complete is as for overall.
func fixes(parts []hostreport.PQPart, complete bool) []string {
	needed := []hostreport.PQPart{}
	for _, answer := range list.All().HarvestNowAnswers() {
		needed = append(needed, counted(parts, answer.Protocol, complete)...)
	}
	return hostreport.FixKinds(needed)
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
