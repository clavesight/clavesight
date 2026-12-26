package tls

// This file makes TLS a subject for clients (see subject.Client): a TLS
// client, or a STARTTLS one, that connects in listening mode. Reading what
// the client sends is in package tlsscan (client.go).

import (
	"fmt"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
)

// ClientSubject is a TLS client as a subject. It holds nothing.
type ClientSubject struct{}

var (
	_ subject.Client = ClientSubject{}
	_ subject.Ranked = ClientSubject{}
)

func (ClientSubject) Name() string { return Name }

func (ClientSubject) Present(report *netreport.Client) bool { return report.TLS != nil }

// BestFirst is the order the findings are listed in.
func (ClientSubject) BestFirst() []string { return BestFirst() }

// Judge classifies everything the client offered.
func (ClientSubject) Judge(report *netreport.Client, c subject.Classifier, f subject.Findings) {
	tls := report.TLS
	classify := func(use, category, name string, primitives []string) judgement.Verdict {
		verdict := c.ClassifyAs(Name, use, name, primitives)
		f.Note(category, name, verdict)
		return verdict
	}
	// A client lists its groups in its order of preference, so what is
	// classical is a fallback if a post-quantum group comes first.
	fallback := subject.FallbackInOrder(c, Name, exchanges(usableGroups(tls)))
	classical := func(use, category, name string, primitives []string) judgement.Verdict {
		verdict := fallback.Classify(c, Name, use, name, primitives)
		if category == "Protocol version" {
			verdict = withoutOwnName(verdict, primitives)
		}
		f.Note(category, name, verdict)
		return verdict
	}

	for i := range tls.ProtocolVersions {
		v := &tls.ProtocolVersions[i]
		f.Judge(tlsreport.PartVersion, v.Version, classical("", "Protocol version", v.Version, v.Primitives))
	}
	for i := range tls.CipherSuites {
		s := &tls.CipherSuites[i]
		f.Judge(tlsreport.PartCipherSuite, s.Name, classical("", "Cipher suite", s.Name, SuitePrimitives(s.Primitives)))
	}
	for i := range tls.Groups {
		g := &tls.Groups[i]
		f.Judge(tlsreport.PartGroup, g.Name, classical(subject.UseKeyExchange, "Key exchange group", g.Name, g.Primitives))
	}
	for i := range tls.SignatureSchemes {
		s := &tls.SignatureSchemes[i]
		f.Judge(tlsreport.PartSignatureScheme, s.Name, classify(subject.UseEndEntity, "Signature scheme", s.Name, s.Primitives))
	}
	for i := range tls.CertificateSignatureSchemes {
		s := &tls.CertificateSignatureSchemes[i]
		f.Judge(tlsreport.PartCertificateSignatureScheme, s.Name, classify(subject.UseCertificateAuthority, "Certificate signature scheme", s.Name, s.Primitives))
	}
}

// usableGroups are the groups the client could agree on: post-quantum ones,
// drafts too, exist only in TLS 1.3, so they are left out if the client offers
// older versions alone. If its versions were not read, all of them stay. This
// is a fact about TLS, not an answer: whether a group that stays counts is for
// the policy's Trust to say.
func usableGroups(tls *tlsreport.ClientReport) []tlsreport.GroupReport {
	is13 := func(v tlsreport.VersionReport) bool { return strings.HasSuffix(v.Version, " 1.3") }
	if len(tls.ProtocolVersions) == 0 || slices.ContainsFunc(tls.ProtocolVersions, is13) {
		return tls.Groups
	}
	return slices.DeleteFunc(slices.Clone(tls.Groups), func(g tlsreport.GroupReport) bool { return slices.ContainsFunc(g.Primitives, catalogue.IsKEMOrDraft) })
}

// whyNone is why the client has no post-quantum key exchange: the usual words,
// or that it lists a group which it cannot use.
func whyNone(tls *tlsreport.ClientReport, usual string) string {
	if len(usableGroups(tls)) < len(tls.Groups) {
		return "lists a post-quantum group, but does not offer " + family(tls) + " 1.3, which it needs"
	}
	return usual
}

// family is "DTLS" for a client that offers DTLS, or else "TLS".
func family(tls *tlsreport.ClientReport) string {
	for _, version := range tls.ProtocolVersions {
		if strings.HasPrefix(version.Version, "DTLS ") {
			return "DTLS"
		}
	}
	return "TLS"
}

// Summary works out the summary lines for a TLS client.
func (ClientSubject) Summary(report *netreport.Client) subject.Summary {
	tls := report.TLS
	groups := tlsanswer.CountGroups(report.Trust, usableGroups(tls))
	const label = "Certificates accepted"
	certificates := subject.Proof(subject.SignatureKinds(report.Trust, tls.SignatureSchemes))
	for _, version := range tls.ProtocolVersions {
		if !strings.HasSuffix(version.Version, " 1.3") {
			groups.AddOlder() // TLS 1.2 and older have no post-quantum key exchange
		}
	}
	for _, suite := range tls.CipherSuites {
		groups.AddProtection(suite.Primitives)
	}
	var line judgement.Line
	switch {
	case groups.Any():
		line = subject.KeyExchangeLine(groups, groups.InOrder())
	case len(tls.Groups) == 0 && len(tls.ProtocolVersions) == 0:
		line = judgement.Line{State: judgement.Unknown, Reason: "no key exchange list was read"}
	default:
		line = judgement.Line{State: judgement.NoPQ, Reason: groups.Without(whyNone(tls, "no post-quantum key exchange offered"))}
	}
	return report.Trust.Summarise(line, label, certificates)
}

// Readiness looks for a post-quantum group in what the client offered.
func (ClientSubject) Readiness(report *netreport.Client) subject.Answer {
	tls := report.TLS
	var answer subject.Answer
	groups := tlsanswer.CountGroups(report.Trust, usableGroups(tls))
	switch {
	case groups.Any():
		answer = subject.Answer{Answer: hostreport.ReadyYes, Why: "offers " + groups.List()}
	case len(tls.ProtocolVersions) == 0:
		answer = subject.Answer{Answer: hostreport.ReadyUnknown, Why: "its offer could not be read"}
	default:
		answer = subject.Answer{Answer: hostreport.ReadyNo, Why: groups.Without(whyNone(tls, "offers no ML-KEM group"))}
	}
	if name := tls.ServerNameRequested; name != "" {
		answer.Why += " (asked for " + name + ")"
	}
	return answer
}

// Draw writes every section of a TLS client report, in the same order and
// under the same names as a TLS server report.
func (s ClientSubject) Draw(report *netreport.Client, v *judgement.Report, d subject.Drawing) {
	tls := report.TLS
	d.Gap()
	d.Table(0, [][]string{
		{"Server name requested:", d.NoneIfEmpty(tls.ServerNameRequested)},
		{"Application protocols:", d.NoneIfEmpty(strings.Join(tls.ALPNProtocols, ", "))},
	})
	d.Summary(s.Summary(report))
	d.Findings(v, tls.Problems)

	d.Section("PROTOCOL VERSIONS", "")
	rows := [][]string{}
	for _, version := range tls.ProtocolVersions {
		rows = append(rows, []string{version.Version, d.VerdictCell(v.Of(tlsreport.PartVersion, version.Version))})
	}
	d.NamedTable(2, []string{"VERSION", d.VerdictColumn()}, rows)

	d.Section("KEY EXCHANGE", "")
	d.Subheading("Groups")
	d.Note(orderNote)
	rows = [][]string{}
	for _, group := range tls.Groups {
		rows = append(rows, []string{group.Name, group.Type, group.ID, d.VerdictCell(v.Of(tlsreport.PartGroup, group.Name))})
	}
	d.NamedTable(4, []string{"NAME", "TYPE", "ID", d.VerdictColumn()}, rows)
	d.Subheading("Key shares sent")
	d.Note("The client sent these " + family(tls) + " 1.3 public keys up front, for the groups it expects the server to choose.")
	rows = [][]string{}
	for _, share := range tls.KeyShares {
		rows = append(rows, []string{share.Name, share.ID, fmt.Sprintf("%d bytes", share.KeyBytes)})
	}
	d.NamedTable(4, []string{"NAME", "ID", "KEY SIZE"}, rows)

	d.Section("CIPHER SUITES", "")
	d.Note(orderNote)
	rows = [][]string{}
	for _, suite := range tls.CipherSuites {
		rows = append(rows, []string{suite.Name, suite.KeyExchange, suite.Authentication, suite.ID, d.VerdictCell(v.Of(tlsreport.PartCipherSuite, suite.Name))})
	}
	d.NamedTable(2, []string{"NAME", "KEY EXCHANGE", "AUTHENTICATION", "ID", d.VerdictColumn()}, rows)

	d.Section("SIGNATURE SCHEMES", "")
	d.Note(signatureNote(tls.SignatureSchemes))
	d.Subheading("For the server's handshake signature")
	layout.SchemeTable(d, 4, tls.SignatureSchemes, v, tlsreport.PartSignatureScheme)
	// Most clients do not send a separate list for certificates; only
	// show it if this one did.
	if len(tls.CertificateSignatureSchemes) > 0 {
		d.Subheading("For certificates")
		layout.SchemeTable(d, 4, tls.CertificateSignatureSchemes, v, tlsreport.PartCertificateSignatureScheme)
	}

	// One thing per line, so a list rather than a table of one column.
	d.List("OTHER SIGNALS", tls.Signals)

	d.Section("EXTENSIONS SENT", "")
	if len(tls.Extensions) == 0 {
		d.Note("(none found)")
	} else {
		d.Line(2, strings.Join(tls.Extensions, ", "))
	}

	drawTranscript(d, report)
	d.Notes(tls.Notes, v)
	d.Problems(tls.Problems)
}

// orderNote says, under a list, that it is in the client's order. Clients
// always list best first as they see it, so the order is the client's
// preference.
const orderNote = "These are in the client's order of preference."

// signatureNote says in one sentence what the signature schemes a client
// accepts mean.
func signatureNote(schemes []tlsreport.SchemeReport) string {
	kinds := subject.SignatureKinds(judgement.Trust{}, schemes) // what is there, whether or not it is trusted
	switch {
	case kinds.Any() && kinds.Classical:
		return "Post-quantum certificates are accepted, and classical ones too."
	case kinds.Any():
		return "Only post-quantum certificates accepted."
	}
	return "Only classical certificates accepted. This does not put traffic recorded today at risk, which depends on the key exchange."
}

// drawTranscript writes, for a STARTTLS client, what was said before TLS
// started. It is particular to the protocol, so it comes after the detail
// sections, just before NOTES.
func drawTranscript(d subject.Drawing, report *netreport.Client) {
	if len(report.StartTLSTranscript) == 0 {
		return
	}
	d.Section("CONVERSATION BEFORE TLS ("+strings.ToUpper(report.StartTLS)+")", "")
	for _, said := range report.StartTLSTranscript {
		d.Line(2, said)
	}
}

// AddToCBOM adds the TLS client's offer to the CBOM and describes the
// client; the CBOM builds the components (see subject.CBOM.AddTLSClient).
func (ClientSubject) AddToCBOM(report *netreport.Client, b subject.CBOM) {
	b.AddTLSClient(report)
	b.AddNotes(report.TLS.Notes, report.TLS.Problems)
}

// Problems is what went wrong reading the client's offer.
func (ClientSubject) Problems(report *netreport.Client) []string {
	if report.TLS == nil {
		return nil
	}
	return report.TLS.Problems
}
