// Package hostanswer says what a machine's post-quantum readiness answers
// mean in the three lines that head a report. The host report and the
// readiness report both use it, so they cannot disagree.
package hostanswer

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Summarise works out the summary lines for a host report, from the
// machine's post-quantum readiness answers (package judge/readiness). A machine
// is many programs rather than one connection, so the words mean:
//
//   - "Harvest now, decrypt later" combines the TLS, SSH and VPN answers
//     (and those of any other subject whose answer is about recorded traffic):
//     protected when every TLS and SSH stack found can use a post-quantum
//     key exchange (and every VPN connection requires one), partly
//     protected when some can, exposed when none can.
//   - "Certificates" is the machine's own.
//   - "Overall" is the two together: PQC safe
//     when the key exchange is protected and every certificate is
//     post-quantum (or there are none), PQC capable when some post-quantum
//     is there but classical is still in use, not yet otherwise.
//
// The reason in brackets on the first line gives the answers it was worked
// out from, so a reader can find them in POST-QUANTUM READINESS further down.
func Summarise(subjects subject.Set, r *hostreport.PQReadiness) subject.Summary {
	if r == nil {
		// Reports saved before readiness existed have no answers.
		return subject.Summary{Harvest: "unknown (this report has no readiness answers)", Status: "unknown"}
	}
	result := subject.Summary{CertificateLabel: "Certificates", Certificate: certificates(r.Certificates)}
	with := func(harvest, status string) subject.Summary {
		result.Harvest, result.Status = harvest, status
		return result
	}

	// The answers that count: a protocol with nothing found is left out.
	answers, parts := []string{}, []string{}
	type named struct{ name, answer string }
	all := []named{}
	for _, own := range subjects.HarvestNowAnswers() { // TLS, SSH, VPN and any like them
		all = append(all, named{own.Label, r.Answer(own.Protocol)})
	}
	// Every protocol is named, so a reader sees that it was looked for: one
	// with nothing found says so, and does not count.
	for _, protocol := range all {
		if protocol.answer == "" || protocol.answer == hostreport.ReadyNone {
			parts = append(parts, protocol.name+" "+hostreport.AnswerWord(hostreport.ReadyNone))
			continue
		}
		answers = append(answers, protocol.answer)
		parts = append(parts, protocol.name+" "+hostreport.AnswerWord(protocol.answer))
	}
	reason := " (" + strings.Join(parts, ", ") + ")"

	var harvest string
	switch {
	case len(answers) == 0:
		names := []string{}
		for _, protocol := range all {
			names = append(names, protocol.name)
		}
		last := len(names) - 1
		return with("unknown (no "+strings.Join(names[:last], ", ")+" or "+names[last]+" software found)", "unknown")
	case allAre(answers, hostreport.ReadyYes):
		harvest = "protected" + reason
	case slices.Contains(answers, hostreport.ReadyYes) || slices.Contains(answers, hostreport.ReadyPartly):
		harvest = "partly protected" + reason
	case slices.Contains(answers, hostreport.ReadyNo):
		harvest = "exposed" + reason
	default:
		return with("unknown"+reason, "unknown")
	}

	var status string
	switch {
	case strings.HasPrefix(harvest, "exposed"):
		status = "not yet"
	case r.Certificates == hostreport.ReadyNo:
		status = "not yet"
	case r.Certificates == hostreport.ReadyUnknown:
		status = "not yet"
	case r.Certificates == hostreport.ReadyPartly:
		status = "PQC capable"
	case strings.HasPrefix(harvest, "protected"):
		status = "PQC safe" // every certificate post-quantum, or none
	default:
		status = "PQC capable"
	}
	return with(harvest, status)
}

// certificates words the line about a machine's own certificates, from its
// readiness answer for them.
func certificates(answer string) string {
	switch answer {
	case hostreport.ReadyYes:
		return "post-quantum"
	case hostreport.ReadyPartly:
		return "post-quantum and older"
	case hostreport.ReadyNo:
		return "not post-quantum"
	case hostreport.ReadyUnknown:
		return "unknown"
	}
	return "none found"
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
