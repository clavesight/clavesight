package output

// This file works out the two summary lines at the top of a TLS, SSH, IKE
// or host report, and of a client report (listening mode).
//
//   - "Harvest now, decrypt later" is about key exchange only: traffic an
//     attacker records today can be decrypted by a future quantum computer
//     unless the key exchange is post-quantum.
//   - "Post-quantum status" is the whole picture, certificates included. A
//     classical certificate does not affect harvest now, decrypt later: it
//     can only be attacked by a quantum computer that exists while the
//     connection is being made. So certificates come later in a migration.

import (
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// overview holds the words for the two summary lines.
// summarise works out the two summary lines for a TLS report.
func summarise(report *tlsreport.Report) overview {
	return asOverview(tlsanswer.Summarise(report))
}

// summariseTLSWith is summarise for a TLS report that is one way into a
// server among others (see tlsanswer.SummariseWith).
func summariseTLSWith(report *tlsreport.Report, otherWays bool) overview {
	return asOverview(tlsanswer.SummariseWith(report, otherWays))
}

// postQuantumGroupNames lists the post-quantum TLS 1.3 groups, and says
// whether a classical group is accepted as well.
func postQuantumGroupNames(groups []tlsreport.GroupReport) ([]string, bool) {
	return tlsanswer.PostQuantumGroupNames(groups)
}

// firstWord gives a summary line's verdict without its reason.
func firstWord(line string) string { return tlsanswer.FirstWord(line) }

func asOverview(s subject.Summary) overview { return overview{harvest: s.Harvest, status: s.Status} }

type overview struct {
	harvest string // protected, partly protected, exposed or unknown
	status  string // PQC safe, PQC capable or not yet
}

// summariseNoPostQuantum works out the two summary lines for a protocol
// that has no post-quantum key exchange at all (Oracle Net's Native
// Network Encryption), once the server has been found.
func summariseNoPostQuantum(found bool, protocol string) overview {
	if !found {
		return overview{"unknown (no " + protocol + " server answered)", "unknown"}
	}
	return overview{"exposed (" + protocol + " has no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
}

// decide turns the facts into the two lines: the post-quantum key exchanges
// found (at least one), whether classical ones are accepted too, whether
// post-quantum and classical signatures are offered, and what to say when
// only the signatures hold it back ("certificate is classical").
func decide(names []string, classicalAccepted, postSig, classicalSig bool, classicalOnly string) overview {
	s := subject.Decide(names, classicalAccepted, postSig, classicalSig, classicalOnly)
	return overview{harvest: s.Harvest, status: s.Status}
}

// A client report gets the same two lines as a server's, from what the
// client offered. The server picks from that offer, so:
//
//   - "Harvest now, decrypt later" is protected when the client offers only
//     post-quantum key exchange, partly protected when it offers it along
//     with classical ones (a server that cannot do post-quantum still gets a
//     classical connection), exposed when it offers none.
//   - "Post-quantum status" asks whether the client accepts post-quantum
//     certificates or host keys from the server.

// summariseHost works out the two summary lines for a host report, from the
// machine's post-quantum readiness answers (hostscan/readiness.go). A machine
// is many programs rather than one connection, so the words mean:
//
//   - "Harvest now, decrypt later" combines the TLS, SSH and VPN answers
//     (and those of any other subject whose answer is about recorded traffic):
//     protected when every TLS and SSH stack found can use a post-quantum
//     key exchange (and every VPN connection requires one), partly
//     protected when some can, exposed when none can.
//   - "Post-quantum status" adds the machine's own certificates: PQC safe
//     when the key exchange is protected and every certificate is
//     post-quantum (or there are none), PQC capable when some post-quantum
//     is there but classical is still in use, not yet otherwise.
//
// The reason in brackets gives the answers it was worked out from, so a
// reader can find them in POST-QUANTUM READINESS further down.
func summariseHost(subjects subject.Set, r *hostreport.PQReadiness) overview {
	if r == nil {
		// Reports saved before readiness existed have no answers.
		return overview{"unknown (this report has no readiness answers)", "unknown"}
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
		return overview{"unknown (no " + strings.Join(names[:last], ", ") + " or " + names[last] + " software found)", "unknown"}
	case allAre(answers, hostreport.ReadyYes):
		harvest = "protected" + reason
	case slices.Contains(answers, hostreport.ReadyYes) || slices.Contains(answers, hostreport.ReadyPartly):
		harvest = "partly protected" + reason
	case slices.Contains(answers, hostreport.ReadyNo):
		harvest = "exposed" + reason
	default:
		return overview{"unknown" + reason, "unknown"}
	}

	var status string
	switch {
	case strings.HasPrefix(harvest, "exposed"):
		status = "not yet (no post-quantum key exchange)"
	case r.Certificates == hostreport.ReadyNo:
		status = "not yet (certificates are classical)"
	case r.Certificates == hostreport.ReadyUnknown:
		status = "not yet (certificates not known)"
	case r.Certificates == hostreport.ReadyPartly:
		status = "PQC capable (classical still in use)"
	case strings.HasPrefix(harvest, "protected"):
		status = "PQC safe" // every certificate post-quantum, or none
	default:
		status = "PQC capable (classical still in use)"
	}
	return overview{harvest, status}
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
