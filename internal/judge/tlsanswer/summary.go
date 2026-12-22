// Package tlsanswer says what a TLS report means for post-quantum
// readiness: the summary lines and the answer. The TLS subjects, the
// readiness report and the text reports all use it, so they cannot
// disagree.
package tlsanswer

// The two summary lines of a TLS report, and the readiness answer. Both are
// made from the same facts and must never disagree, so they are together.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// PostQuantumGroupNames lists the post-quantum TLS 1.3 groups, and says
// whether a classical group is accepted as well.
func PostQuantumGroupNames(groups []tlsreport.GroupReport) (names []string, classical bool) {
	for _, group := range groups {
		if group.IsPostQuantum() {
			names = append(names, group.Name)
		} else {
			classical = true
		}
	}
	return names, classical
}

// oldVersionAccepted is true if the server accepts any version older than
// TLS 1.3 (or DTLS 1.3). Those versions have no post-quantum key exchange,
// so a client that cannot do TLS 1.3 gets a classical one.
func oldVersionAccepted(versions []tlsreport.VersionReport) bool {
	for _, version := range versions {
		if version.Supported && !strings.HasSuffix(version.Version, " 1.3") {
			return true
		}
	}
	return false
}

// anyVersionAccepted says whether the server accepted any version at all.
func anyVersionAccepted(versions []tlsreport.VersionReport) bool {
	for _, version := range versions {
		if version.Supported {
			return true
		}
	}
	return false
}

// Summarise works out the summary lines for a TLS report.
func Summarise(report *tlsreport.Report) subject.Summary {
	return SummariseWith(report, false)
}

// SummariseWith is Summarise for a TLS report that is one way into a server
// among others: otherWays is true when the server also accepts connections
// that do not go through this TLS (a VNC server's other security types),
// which count as classical key exchange.
func SummariseWith(report *tlsreport.Report, otherWays bool) subject.Summary {
	names, classicalGroup := PostQuantumGroupNames(report.KeyExchange.TLS13Groups)
	post, classicalScheme := certificateKinds(report)
	// The answers for a server without post-quantum key exchange, which
	// still has a certificate to speak of.
	without := func(state, reason, status string) subject.Summary {
		return subject.Summary{Harvest: judgement.Line{State: state, Reason: reason}, Status: judgement.Line{State: status},
			CertificateLabel: certificateLabel, Certificate: subject.Proof(post, classicalScheme)}
	}
	classicalAccepted := classicalGroup || oldVersionAccepted(report.ProtocolVersions) || otherWays

	if len(names) == 0 {
		// The same cases the readiness answer calls unknown (see
		// Answer), so the two never disagree.
		for _, problem := range report.Problems {
			if strings.Contains(problem, "SCAN STOPPED EARLY") {
				return without(judgement.Unknown, "the scan stopped early", judgement.Unknown)
			}
			if strings.HasPrefix(problem, tlsreport.UnansweredPostQuantum) {
				return without(judgement.Unknown, "some offers got no answer", judgement.Unknown)
			}
		}
		if !anyVersionAccepted(report.ProtocolVersions) {
			return without(judgement.Unknown, "no TLS version was accepted", judgement.Unknown)
		}
		return without(judgement.Exposed, "no post-quantum key exchange", judgement.NotYet)
	}

	return subject.Decide(names, classicalAccepted, post, classicalScheme, certificateLabel)
}

const certificateLabel = "Certificate"

// certificateKinds says which kinds of certificate a server can prove itself
// with: from the signature schemes it accepts in TLS 1.3, else in TLS 1.2,
// else from the keys of the certificates it sent.
func certificateKinds(report *tlsreport.Report) (post, classical bool) {
	for _, schemes := range [][]tlsreport.SchemeReport{report.SignatureSchemes.TLS13, report.SignatureSchemes.TLS12} {
		if post, classical = subject.SignatureKinds(schemes); post || classical {
			return post, classical
		}
	}
	for _, certificate := range report.Certificates {
		if catalogue.HasSignature(keyPrimitives(certificate.PublicKey)) {
			post = true
		} else {
			classical = true
		}
	}
	return post, classical
}

func keyPrimitives(key certinfo.PublicKeyReport) []string {
	return certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve)
}

// WithQUIC combines a web server's summary lines with those of the QUIC
// (HTTP/3) service it advertised. A browser may use either, so both
// count: if the two agree, the TLS lines stay as they are; if not, each
// line takes the weaker word and names both, as the host report does
// ("partly protected (TLS protected, QUIC exposed)").
//
// "Harvest now, decrypt later" mixes as the host report's answers do:
// protected only if both are, partly protected if either is protected
// or partly, exposed if both are exposed (an unknown QUIC answer leaves
// the TLS one partly standing: "partly protected (TLS protected, QUIC
// unknown)"). The certificate and overall lines take the weaker of the two,
// unknown counting as the weakest, as nothing can be claimed for it.
func WithQUIC(tls, quic subject.Summary) subject.Summary {
	// A line whose verdict is the same for both stays as the TLS one.
	result := tls
	both := func(state, tls, quic string) judgement.Line {
		return judgement.Line{State: state, Reason: "TLS " + tls + ", QUIC " + quic}
	}
	if t, q := tls.Harvest.State, quic.Harvest.State; t != q {
		state := judgement.PartlyProtected
		if t == judgement.Exposed && q == judgement.Unknown || q == judgement.Exposed && t == judgement.Unknown {
			state = judgement.Exposed
		}
		result.Harvest = both(state, t, q)
	}
	if t, q := tls.Status.State, quic.Status.State; t != q {
		result.Status = both(weaker(statusStrength, t, q), t, q)
	}
	if t, q := tls.Certificate.State, quic.Certificate.State; t != q {
		result.Certificate = both(weaker(proofStrength, t, q), t, q)
	}
	return result
}

// How much each word of a summary line claims, the weakest first: nothing
// can be claimed for one that is unknown.
var (
	statusStrength = []string{judgement.Unknown, judgement.NotYet, judgement.PQCCapable, judgement.PQCSafe}
	proofStrength  = []string{judgement.Unknown, judgement.ProofClassical, judgement.ProofBoth, judgement.ProofPostQuantum}
)

// weaker gives the one of two words that claims less, by a list like those
// above.
func weaker(strength []string, a, b string) string {
	if slices.Index(strength, b) < slices.Index(strength, a) {
		return b
	}
	return a
}

// Answer answers the readiness question for a TLS server scan: does it
// accept a post-quantum key exchange?
func Answer(report *tlsreport.Report) subject.Answer {
	newest, hasTLS13 := "", false
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			newest = version.Version // the list runs from oldest to newest
			hasTLS13 = hasTLS13 || version.Version == "TLS 1.3"
		}
	}
	groups := report.KeyExchange.TLS13Groups
	if names := PostQuantumGroups(groups); len(names) > 0 {
		return subject.Answer{Answer: hostreport.ReadyYes, Why: "accepts " + strings.Join(names, ", ")}
	}
	for _, problem := range report.Problems {
		if strings.Contains(problem, "SCAN STOPPED EARLY") {
			return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "the scan stopped early, so the results are incomplete"}
		}
	}
	for _, problem := range report.Problems {
		if strings.HasPrefix(problem, tlsreport.UnansweredPostQuantum) {
			return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "some offers got no answer, so the result is incomplete"}
		}
	}
	switch {
	case newest == "":
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "no TLS version was accepted"}
	case !hasTLS13:
		return subject.Answer{Answer: hostreport.ReadyNo, Why: "no TLS 1.3 (newest accepted is " + newest + "), which post-quantum key exchange needs"}
	case len(groups) == 0:
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "TLS 1.3 accepted, but its key exchange groups could not be listed"}
	}
	return subject.Answer{Answer: hostreport.ReadyNo, Why: "TLS 1.3, but no ML-KEM group accepted"}
}

// PostQuantumGroups names the groups with a post-quantum key exchange.
func PostQuantumGroups(groups []tlsreport.GroupReport) []string {
	names := []string{}
	for _, group := range groups {
		if catalogue.HasKEM(group.Primitives) {
			names = append(names, group.Name)
		}
	}
	return names
}
