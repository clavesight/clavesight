package output

// This file works out the summary lines at the top of a TLS, SSH, IKE
// or host report, and of a client report (listening mode).
//
//   - "Harvest now, decrypt later" is about key exchange only: traffic an
//     attacker records today can be decrypted by a future quantum computer
//     unless the key exchange is post-quantum.
//   - "Certificate" (or "Host key") is what proves who the far end is. A
//     classical one does not affect harvest now, decrypt later: it can only
//     be attacked by a quantum computer that exists while the connection is
//     being made. So certificates come later in a migration.
//   - "Overall" is the two together.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
)

// overview holds the words for the summary lines.
// summarise works out the two summary lines for a TLS report.
func summarise(report *tlsreport.Report) overview {
	return asOverview(tlsanswer.Summarise(report))
}

func asOverview(s subject.Summary) overview {
	return overview{harvest: s.Harvest, certificate: s.Certificate, certificateLabel: s.CertificateLabel, status: s.Status}
}

// overview holds the words of subject.Summary, which see.
type overview struct {
	harvest string // protected, partly protected, exposed or unknown
	// fix is the kind of work that would protect the rest
	// (hostreport.FixText), for a machine only: it cannot be told from
	// outside. "" where there is nothing to fix.
	fix              string
	certificate      string // "" where there are no certificates or keys
	certificateLabel string
	status           string // PQC safe, PQC capable or not yet
}

// A client report gets the same lines as a server's, from what the
// client offered. The server picks from that offer, so:
//
//   - "Harvest now, decrypt later" is protected when the client offers only
//     post-quantum key exchange, partly protected when it offers it along
//     with classical ones (a server that cannot do post-quantum still gets a
//     classical connection), exposed when it offers none.
//   - "Certificates accepted" says whether the client accepts post-quantum
//     certificates or host keys from the server.

// summariseHost works out the summary lines for a host report, from the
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
func summariseHost(subjects subject.Set, r *hostreport.PQReadiness) overview {
	if r == nil {
		// Reports saved before readiness existed have no answers.
		return overview{harvest: "unknown (this report has no readiness answers)", status: "unknown"}
	}
	result := overview{certificateLabel: "Certificates", certificate: hostCertificates(r.Certificates),
		fix: hostreport.FixText(r.Fixes)}
	with := func(harvest, status string) overview {
		result.harvest, result.status = harvest, status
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

// hostCertificates words the line about a machine's own certificates, from
// its readiness answer for them.
func hostCertificates(answer string) string {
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
