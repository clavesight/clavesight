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
		if version.Supported && !isTLS13(version.Version) {
			return true
		}
	}
	return false
}

// isTLS13 says whether a version is TLS 1.3 or DTLS 1.3, the first with
// post-quantum key exchange.
func isTLS13(version string) bool { return strings.HasSuffix(version, " 1.3") }

// anyVersionAccepted says whether the server accepted any version at all.
func anyVersionAccepted(versions []tlsreport.VersionReport) bool {
	for _, version := range versions {
		if version.Supported {
			return true
		}
	}
	return false
}

// Summarise works out the summary lines for a TLS report. trust is that of
// the report it is part of.
func Summarise(trust judgement.Trust, report *tlsreport.Report) subject.Summary {
	return SummariseWith(trust, report, nil)
}

// SummariseWith is Summarise for a TLS report that is one way into a server
// among others: otherWays holds the primitives of each one that does not go
// through this TLS (a VNC server's other security types). They count as
// classical key exchange, or as no encryption.
func SummariseWith(trust judgement.Trust, report *tlsreport.Report, otherWays [][]string) subject.Summary {
	groups := CountGroups(trust, report.KeyExchange.TLS13Groups)
	order := orderOf(groups, report.KeyExchange)
	if oldVersionAccepted(report.ProtocolVersions) || len(otherWays) > 0 {
		groups.AddOlder()
	}
	for _, primitives := range otherWays {
		groups.AddProtection(primitives)
	}
	for _, listing := range report.CipherSuites {
		for _, suite := range listing.Suites {
			groups.AddProtection(suite.Primitives)
		}
	}
	return trust.Summarise(keyExchange(groups, order, report), certificateLabel, subject.Proof(certificateKinds(trust, report)))
}

// orderOf says whether a client that prefers a post-quantum group gets it. In
// TLS 1.3 the server chooses the group, by its own order or by the client's.
func orderOf(groups *subject.Tally, kex tlsreport.KeyExchangeReport) subject.Fallback {
	switch {
	case kex.TLS13GroupsPreference == tlsreport.PreferenceServer, kex.TLS13GroupsPreference == tlsreport.PreferenceUnknownFirst:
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
		line := subject.KeyExchangeLine(groups, order)
		// "Only" needs a refusal of TLS 1.2, not silence.
		if line.State == judgement.PQOnly && (hasProblem(report, tlsreport.UnansweredTLS12) || hasProblem(report, tlsreport.UnansweredDTLS12)) {
			return judgement.Line{State: judgement.Unknown, Reason: "accepts " + groups.List() + ", but did not say whether it accepts TLS 1.2"}
		}
		if line.State == judgement.PQOnly && hasProblem(report, tlsreport.UnansweredClassical) {
			return judgement.Line{State: judgement.Unknown, Reason: "accepts " + groups.List() + ", but did not say whether it accepts classical key exchange"}
		}
		return line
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
	for _, version := range report.ProtocolVersions {
		// A server that accepts TLS 1.3 accepts some group in it, which may be
		// a post-quantum one, so none listed means the scan did not find out.
		if version.Supported && isTLS13(version.Version) && len(report.KeyExchange.TLS13Groups) == 0 {
			return judgement.Line{State: judgement.Unknown, Reason: "TLS 1.3 accepted, but its key exchange groups could not be listed"}
		}
	}
	return judgement.Line{State: judgement.NoPQ, Reason: groups.Without("no post-quantum key exchange")}
}

// hasProblem says whether the scan reported a problem that starts so.
func hasProblem(report *tlsreport.Report, start string) bool {
	return slices.ContainsFunc(report.Problems, func(problem string) bool { return strings.HasPrefix(problem, start) })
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

// Answer answers the readiness question for a TLS server scan: does it
// accept a post-quantum key exchange?
func Answer(trust judgement.Trust, report *tlsreport.Report) subject.Answer {
	newest, hasTLS13 := "", false
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			newest = version.Version // the list runs from oldest to newest
			hasTLS13 = hasTLS13 || isTLS13(version.Version)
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
