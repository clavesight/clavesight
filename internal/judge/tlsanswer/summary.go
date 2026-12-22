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

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// CountGroups counts the TLS 1.3 groups that are post-quantum, and the rest.
func CountGroups(trust judgement.Trust, groups []tlsreport.GroupReport) *subject.Tally {
	tally := subject.CountKeyExchanges(trust)
	for _, group := range groups {
		tally.Add(group.Name, group.Primitives)
	}
	return tally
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

// Answered says whether a scan learnt anything about a service: whether it
// accepted any version at all.
func Answered(report *tlsreport.Report) bool { return anyVersionAccepted(report.ProtocolVersions) }

// Summarise works out the summary lines for a TLS report. trust is that of
// the report it is part of.
func Summarise(trust judgement.Trust, report *tlsreport.Report) subject.Summary {
	return SummariseWith(trust, report, false)
}

// SummariseWith is Summarise for a TLS report that is one way into a server
// among others: otherWays is true when the server also accepts connections
// that do not go through this TLS (a VNC server's other security types),
// which count as classical key exchange.
func SummariseWith(trust judgement.Trust, report *tlsreport.Report, otherWays bool) subject.Summary {
	groups := CountGroups(trust, report.KeyExchange.TLS13Groups)
	order := orderOf(groups, report.KeyExchange)
	if oldVersionAccepted(report.ProtocolVersions) || otherWays {
		groups.AddOlder()
	}
	return trust.Summarise(keyExchange(groups, order, report), certificateLabel, subject.Proof(certificateKinds(trust, report)))
}

// orderOf says whether a client that prefers a post-quantum group gets it. In
// TLS 1.3 the server chooses the group, by its own order or by the client's.
func orderOf(groups *subject.Tally, kex tlsreport.KeyExchangeReport) subject.Fallback {
	switch {
	case kex.TLS13GroupsPreference == tlsreport.PreferenceServer:
		return groups.InOrder()
	case kex.TLS13GroupsPreference == tlsreport.PreferenceClient, !groups.Classical: // with nothing classical, any order gives one
		return groups.IfAny()
	}
	return subject.FallbackUnknown
}

// keyExchange words the first line. Without a post-quantum group, it calls
// unknown the same cases as the readiness answer (see Answer), so the two
// never disagree.
func keyExchange(groups *subject.Tally, order subject.Fallback, report *tlsreport.Report) judgement.Line {
	if groups.Any() {
		return subject.KeyExchangeLine(groups, order)
	}
	for _, problem := range report.Problems {
		if strings.Contains(problem, "SCAN STOPPED EARLY") {
			return judgement.Line{State: judgement.Unknown, Reason: "the scan stopped early"}
		}
		if strings.HasPrefix(problem, tlsreport.UnansweredPostQuantum) {
			return judgement.Line{State: judgement.Unknown, Reason: "some offers got no answer"}
		}
	}
	if !anyVersionAccepted(report.ProtocolVersions) {
		return judgement.Line{State: judgement.Unknown, Reason: "no TLS version was accepted"}
	}
	return judgement.Line{State: judgement.NoPQ, Reason: groups.Without("no post-quantum key exchange")}
}

const certificateLabel = "Certificate"

// certificateKinds says which kinds of certificate a server can prove itself
// with: from the signature schemes it accepts in TLS 1.3, else in TLS 1.2,
// else from the keys of the certificates it sent.
func certificateKinds(trust judgement.Trust, report *tlsreport.Report) *subject.Tally {
	for _, schemes := range [][]tlsreport.SchemeReport{report.SignatureSchemes.TLS13, report.SignatureSchemes.TLS12} {
		if len(schemes) > 0 {
			return subject.SignatureKinds(trust, schemes)
		}
	}
	keys := subject.CountSignatures(trust)
	for _, certificate := range report.Certificates {
		keys.Add(certificate.PublicKey.Text(), keyPrimitives(certificate.PublicKey))
	}
	return keys
}

func keyPrimitives(key certinfo.PublicKeyReport) []string {
	return certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve)
}

// WithQUIC combines a web server's summary lines with those of the QUIC
// (HTTP/3) service it advertised. A browser may use either, so both count: a
// line on which the two agree stays as the TLS one, and any other takes the
// weaker word and names both: "No PQ (TLS PQ with fallback, QUIC No PQ)".
func WithQUIC(tls, quic subject.Summary) subject.Summary {
	result := tls
	combine := func(line *judgement.Line, strength []string, quic judgement.Line) {
		if line.State != quic.State {
			*line = judgement.Line{State: weaker(strength, line.State, quic.State), Reason: "TLS " + line.State + ", QUIC " + quic.State}
		}
	}
	combine(&result.KeyExchange, keyExchangeStrength, quic.KeyExchange)
	combine(&result.Certificate, proofStrength, quic.Certificate)
	combine(&result.Status, statusStrength, quic.Status)
	return result
}

// How much each word of a summary line claims, the weakest first. One known to
// be at fault comes before one that is unknown, whatever the other is.
var (
	keyExchangeStrength = []string{judgement.NoPQ, judgement.ClassicalPreferred, judgement.Unknown, judgement.PQWithFallback, judgement.PQOnly}
	proofStrength       = []string{judgement.Unknown, judgement.ProofClassical, judgement.ProofBoth, judgement.ProofPostQuantum}
	statusStrength      = []string{judgement.KeyExchangeNotReady, judgement.Unknown, judgement.CertificateNotReady, judgement.Ready}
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
func Answer(trust judgement.Trust, report *tlsreport.Report) subject.Answer {
	newest, hasTLS13 := "", false
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			newest = version.Version // the list runs from oldest to newest
			hasTLS13 = hasTLS13 || version.Version == "TLS 1.3"
		}
	}
	groups := CountGroups(trust, report.KeyExchange.TLS13Groups)
	if groups.Any() {
		return subject.Answer{Answer: hostreport.ReadyYes, Why: "accepts " + groups.List()}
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
	case len(report.KeyExchange.TLS13Groups) == 0:
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "TLS 1.3 accepted, but its key exchange groups could not be listed"}
	}
	return subject.Answer{Answer: hostreport.ReadyNo, Why: groups.Without("TLS 1.3, but no ML-KEM group accepted")}
}
