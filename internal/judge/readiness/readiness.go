// Package readiness works out a machine's post-quantum readiness summary: can this
// machine's TLS stacks negotiate ML-KEM, and can its SSH offer a
// post-quantum key exchange? The answer is "yes" (every part can),
// "partly" (some can), "no" (none can: some certainly not, the rest not
// known) or "unknown" (nothing known either way).
//
// It is built from the report alone (Assess), never from the machine or
// from the policy's classifications, so a saved result gives the same
// answer anywhere, and a later version's better rules reach old results. A
// policy file has one say in it, and only to make it stricter: the
// algorithms it does not trust do not count (report.Trust, see
// judgement.Trust). Each part says why it can or cannot. The
// parts come from the finders and subjects that know their kind (the
// libraries' in package subject/libraries, which takes the crypto policy and
// FIPS mode into account); this package gathers them, with the Java
// installations', and works out the answers.
package readiness

import (
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// AssessSaved works out the readiness of a report read from a results
// file, with this version's rules. A report saved by an earlier version
// has no facts to do it from and keeps the answer it was saved with.
func AssessSaved(subjects subject.Set, report *hostreport.Report) {
	if report.ReadinessFacts != nil {
		report.PQReadiness = Assess(subjects, report)
		return
	}
	answerSoftware(subjects, report)
	if report.Trust.Stricter() {
		// The saved answer counts algorithms that the policy file does not
		// trust, and cannot be worked out again. No answer is better than
		// one that is too good.
		report.PQReadiness = nil
	}
}

// answerSoftware has the finders work out what each piece of software can do.
func answerSoftware(subjects subject.Set, report *hostreport.Report) {
	for _, finder := range subjects.Finders {
		if answering, ok := finder.(subject.Answering); ok {
			answering.AnswerEntries(report)
		}
	}
}

// reportParts gives the report's parts of readiness parts.
func reportParts(parts []subject.StackPart) []hostreport.PQPart {
	plain := make([]hostreport.PQPart, 0, len(parts))
	for _, part := range parts {
		plain = append(plain, part.PQPart)
	}
	return plain
}

// Assess works out the readiness summary from a report.
func Assess(subjects subject.Set, report *hostreport.Report) *hostreport.PQReadiness {
	r := &hostreport.PQReadiness{Answers: hostreport.Answers{}}
	// The entries' own answers first, as the parts below repeat them.
	answerSoftware(subjects, report)
	for _, s := range subjects.Hosts {
		if answering, ok := s.(subject.Answering); ok {
			answering.AnswerEntries(report)
		}
	}
	// The parts are gathered with the files that tell whether they are
	// used, until applyUse has looked.
	var parts []subject.StackPart
	for _, finder := range subjects.Finders { // the finders: the libraries, the Java installations, Bouncy Castle in Java archives, .NET Framework programs, Go programs
		parts = append(parts, stacks(finder, report)...)
	}

	// The subjects whose parts count with the stacks (SChannel, the .NET
	// Framework, WinHTTP, the OpenSSH server and client), in the order of
	// the list.
	for _, s := range subjects.Hosts {
		parts = append(parts, stacks(s, report)...)
	}
	r.Parts = ApplyUse(subjects, report, parts) // use.go
	// The policy file's say. The parts added below have had it already: they
	// are not software but settings, services and certificates, whose
	// subjects ask report.Trust about the algorithms themselves.
	for i := range r.Parts {
		r.Parts[i].ApplyTrust(report.Trust)
	}
	// The parts that depend on those (a listening service's, on the library
	// it uses).
	for _, s := range subjects.Hosts {
		if concluding, ok := s.(subject.Concluding); ok {
			r.Parts = append(r.Parts, concluding.Conclude(report, r.Parts)...)
		}
	}
	complete := report.Running != nil && report.Running.Complete
	// The answers judged from the stacks found (TLS and SSH), before those
	// of the subjects below.
	for _, answer := range subjects.HarvestNowAnswers() {
		if answer.FromStacks {
			r.Answers.Set(answer.With(Overall(r.Parts, answer.Protocol, complete)))
		}
	}
	// The subjects that give parts of their own (disk encryption) or with
	// the stacks' (VPN), and their answers. An answer is given for a subject
	// whose facts were found, or whose parts the stacks hold (VPN software
	// with no settings), not for a machine with neither.
	for _, s := range subjects.Hosts {
		if s.Present(report) {
			r.Parts = append(r.Parts, s.Readiness(report)...)
		}
		if answer := s.ReadinessAnswer(); answer.Protocol != "" && !answer.FromStacks {
			if value := Overall(r.Parts, answer.Protocol, complete); s.Present(report) || value != hostreport.ReadyNone {
				r.Answers.Set(answer.With(value))
			}
		}
	}
	for i := range r.Parts {
		part := &r.Parts[i]
		if is := containerOf(report.ContainerFolders, part.Path); is != "" {
			part.In = is // not for a certificate in a running container, which has its own
		}
	}
	if report.ReadinessFacts != nil {
		r.Images = ImageAnswers(r.Parts, report.ReadinessFacts.Images)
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

// answerIn gives a part the answer it has in one image (PQPart.InImages).
func answerIn(image hostreport.ContainerImage, part hostreport.PQPart) hostreport.PQPart {
	i := slices.IndexFunc(part.InImages, func(a hostreport.AnswerInImage) bool {
		return containerpaths.Image{Name: a.Image, Layers: a.Layers}.Is(image.Name, image.Layers)
	})
	if i >= 0 {
		part.PostQuantum, part.Why = part.InImages[i].PostQuantum, part.InImages[i].Why
	}
	return part
}

// ImageAnswers judges each image on the parts a container made from it
// would see.
func ImageAnswers(parts []hostreport.PQPart, images []hostreport.ContainerImage) []hostreport.ImageReadiness {
	result := []hostreport.ImageReadiness{}
	for _, image := range images {
		own := []hostreport.PQPart{}
		for _, folder := range image.Layers {
			for _, part := range parts {
				inside, found := strings.CutPrefix(part.Path, folder+"/")
				if !found || slices.Contains(image.Hidden, part.Path) {
					continue
				}
				part = answerIn(image, part)
				part.Path, part.In = "/"+inside, ""
				// Within its image it is not "bundled": it may well be the
				// image's own system library.
				part.Bundled = false
				own = append(own, part)
			}
		}
		// What a container has set up differently is known by the container's name,
		// as the program itself is in its image.
		for _, part := range parts {
			if image.Container && ofContainer(image, part) {
				own = append(own, part)
			}
		}
		// A container with no TLS or SSH files of its own says nothing.
		if len(own) == 0 && image.Container {
			continue
		}
		result = append(result, hostreport.ImageReadiness{Name: image.Name, Parts: own,
			Answers: hostreport.NewAnswers(hostreport.AnswerTLS, Overall(own, hostreport.AnswerTLS, false), hostreport.AnswerSSH, Overall(own, hostreport.AnswerSSH, false))})
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// ofContainer says whether a part is about this container and has its path there, not
// in the folder of its own files. The container's entry is called "Docker container
// web (its own files)", and the part's item "Docker container web".
func ofContainer(image hostreport.ContainerImage, part hostreport.PQPart) bool {
	if part.Item == "" || !strings.HasPrefix(image.Name, part.Item+" (") {
		return false
	}
	return !slices.ContainsFunc(image.Layers, func(folder string) bool { return strings.HasPrefix(part.Path, folder+"/") })
}

// Overall turns the parts of one protocol into the machine's answer.
//
// If every running program was seen (complete) and some part of this
// protocol is in use, parts not seen in use do not count: an old library
// left on the disk, that nothing runs and no program needs, does not spoil
// the answer of a machine whose software is ready. A library that programs
// on the disk need ("linked") counts, as they can be started at any time.
// Otherwise every part counts.
func Overall(parts []hostreport.PQPart, protocol string, complete bool) string {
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

// stacks gives the readiness parts of a host subject or finder that is
// Stacked (none for one that is not).
func stacks(source any, report *hostreport.Report) []subject.StackPart {
	stacked, ok := source.(subject.Stacked)
	if !ok {
		return nil
	}
	return stacked.Stacks(report)
}
