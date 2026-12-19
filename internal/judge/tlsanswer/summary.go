// Package tlsanswer says what a TLS report means for post-quantum
// readiness: the summary lines and the answer. The TLS subjects, the
// readiness report and the text reports all use it, so they cannot
// disagree.
package tlsanswer

// The two summary lines of a TLS report, and the readiness answer. Both are
// made from the same facts and must never disagree, so they are together.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/pqc"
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
	without := func(harvest, status string) subject.Summary {
		return subject.Summary{Harvest: harvest, Status: status,
			CertificateLabel: certificateLabel, Certificate: subject.Proof(post, classicalScheme)}
	}
	classicalAccepted := classicalGroup || oldVersionAccepted(report.ProtocolVersions) || otherWays

	if len(names) == 0 {
		// The same cases the readiness answer calls unknown (see
		// Answer), so the two never disagree.
		for _, problem := range report.Problems {
			if strings.Contains(problem, "SCAN STOPPED EARLY") {
				return without("unknown (the scan stopped early)", "unknown")
			}
			if strings.HasPrefix(problem, tlsreport.UnansweredPostQuantum) {
				return without("unknown (some offers got no answer)", "unknown")
			}
		}
		if !anyVersionAccepted(report.ProtocolVersions) {
			return without("unknown (no TLS version was accepted)", "unknown")
		}
		return without("exposed (no post-quantum key exchange)", "not yet")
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
		if subject.IsPostQuantumSignature(keyPrimitives(certificate.PublicKey)) {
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
	tlsHarvest, quicHarvest := FirstWord(tls.Harvest), FirstWord(quic.Harvest)
	tlsStatus, quicStatus := FirstWord(tls.Status), FirstWord(quic.Status)

	// A line whose verdict is the same for both stays as the TLS one.
	result := tls
	if tlsHarvest != quicHarvest {
		switch {
		case tlsHarvest == "exposed" && quicHarvest == "unknown",
			quicHarvest == "exposed" && tlsHarvest == "unknown":
			result.Harvest = "exposed"
		default:
			result.Harvest = "partly protected"
		}
		result.Harvest += " (TLS " + tlsHarvest + ", QUIC " + quicHarvest + ")"
	}
	if tlsStatus != quicStatus {
		rank := map[string]int{"PQC safe": 3, "PQC capable": 2, "not yet": 1, "unknown": 0}
		weaker := tlsStatus
		if rank[quicStatus] < rank[tlsStatus] {
			weaker = quicStatus
		}
		result.Status = weaker + " (TLS " + tlsStatus + ", QUIC " + quicStatus + ")"
	}
	if tlsProof, quicProof := FirstWord(tls.Certificate), FirstWord(quic.Certificate); tlsProof != quicProof {
		rank := map[string]int{"post-quantum": 3, "post-quantum and older": 2, "not post-quantum": 1, "unknown": 0}
		weaker := tlsProof
		if rank[quicProof] < rank[tlsProof] {
			weaker = quicProof
		}
		result.Certificate = weaker + " (TLS " + tlsProof + ", QUIC " + quicProof + ")"
	}
	return result
}

// FirstWord gives a summary line's verdict without its reason: "partly
// protected (X25519MLKEM768; ...)" becomes "partly protected", "PQC
// capable (classical still accepted)" becomes "PQC capable".
func FirstWord(line string) string {
	word, _, _ := strings.Cut(line, " (")
	return word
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
		if pqc.HasKEM(group.Primitives) {
			names = append(names, group.Name)
		}
	}
	return names
}
