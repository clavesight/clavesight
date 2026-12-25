// Package hostanswer says what a machine's post-quantum readiness answers
// mean in the three lines that head a report. The host report and the
// readiness report both use it, so they cannot disagree.
package hostanswer

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// Summarise works out the summary lines for a host report, from the
// machine's post-quantum readiness answers (package judge/readiness). A machine
// is many programs rather than one connection, so its key exchange has words of
// its own, which combine the TLS, SSH and VPN answers (and those of any other
// subject whose answer is about recorded traffic): "PQ in all software", "PQ in
// some software" or "No PQ". The reason in brackets gives the answers it was
// worked out from, so a reader can find them in POST-QUANTUM READINESS further
// down.
func Summarise(subjects subject.Set, trust judgement.Trust, r *hostreport.PQReadiness) subject.Summary {
	if r == nil {
		// Reports saved before readiness existed have no answers.
		return judgement.UnknownSummary("this report has no readiness answers")
	}
	return trust.Summarise(keyExchange(subjects, r), ProofLabel, proof(subjects, r))
}

// keyExchange words the first line.
func keyExchange(subjects subject.Set, r *hostreport.PQReadiness) judgement.Line {
	// Every protocol is named, so a reader sees that it was looked for: one
	// with nothing found says so, and does not count.
	answers, parts, names := []string{}, []string{}, []string{}
	for _, own := range subjects.HarvestNowAnswers() { // TLS, SSH, VPN and any like them
		names = append(names, own.Label)
		answer := r.Answer(own.Protocol)
		if answer == "" || answer == hostreport.ReadyNone {
			parts = append(parts, own.Label+" "+hostreport.AnswerWord(hostreport.ReadyNone))
			continue
		}
		answers = append(answers, answer)
		parts = append(parts, own.Label+" "+hostreport.AnswerWord(answer))
	}
	if len(answers) == 0 {
		last := len(names) - 1
		return judgement.Line{State: judgement.Unknown, Reason: "no " + strings.Join(names[:last], ", ") + " or " + names[last] + " software found"}
	}
	return judgement.Line{State: Word(answers...), Reason: strings.Join(parts, ", ")}
}

// Word gives the key exchange word for the answers of a machine, or of a
// container image, leaving out those for which nothing was found.
func Word(answers ...string) string {
	counted := slices.DeleteFunc(slices.Clone(answers), func(answer string) bool { return answer == "" || answer == hostreport.ReadyNone })
	switch {
	case len(counted) == 0:
		return judgement.Unknown
	case allAre(counted, hostreport.ReadyYes):
		return judgement.PQInAll
	case slices.Contains(counted, hostreport.ReadyYes) || slices.Contains(counted, hostreport.ReadyPartly):
		return judgement.PQInSome
	case slices.Contains(counted, hostreport.ReadyNo):
		return judgement.NoPQ
	}
	return judgement.Unknown
}

// ProofLabel is what the line about a machine's certificates and keys is called.
const ProofLabel = "Certificates and SSH keys"

// proof words that line, from the answers about the machine's own certificates
// and about its SSH servers' keys. Where the two differ, the reason gives each.
func proof(subjects subject.Set, r *hostreport.PQReadiness) judgement.Line {
	answers, parts := []string{}, []string{}
	kinds := subjects.ProofAnswers()
	slices.SortFunc(kinds, func(a, b subject.MachineAnswer) int { return strings.Compare(a.Label, b.Label) }) // as in ProofLabel
	for _, own := range kinds {
		if answer := r.Answer(own.Protocol); answer != "" && answer != hostreport.ReadyNone {
			answers = append(answers, answer)
			parts = append(parts, own.Label+": "+proofWord([]string{answer}))
		}
	}
	line := judgement.Line{State: proofWord(answers)}
	if len(answers) > 1 && !allAre(answers, answers[0]) {
		line.Reason = strings.Join(parts, ", ")
	}
	return line
}

// proofWord gives the word for the answers that were found.
func proofWord(answers []string) string {
	switch {
	case len(answers) == 0:
		return judgement.ProofNoneFound
	case allAre(answers, hostreport.ReadyYes):
		return judgement.ProofPostQuantum
	case slices.Contains(answers, hostreport.ReadyYes) || slices.Contains(answers, hostreport.ReadyPartly):
		return judgement.ProofSome
	case slices.Contains(answers, hostreport.ReadyNo):
		return judgement.ProofClassical
	}
	return judgement.Unknown
}

// allAre says whether every answer in the list is the given one.
func allAre(answers []string, want string) bool {
	for _, answer := range answers {
		if answer != want {
			return false
		}
	}
	return true
}
