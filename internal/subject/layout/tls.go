package layout

// The sections of a TLS report. Every subject that produces one (a plain
// TLS server, STARTTLS, QUIC, DTLS, VNC, SQL Server ...) draws it with
// these, so it looks the same wherever it comes from.

import (
	"fmt"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// formatDate writes a time as a date.
func formatDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}

// describeKey describes a certificate's public key: "RSA 2048 bits" or
// "ECDSA P-256".
func describeKey(key certinfo.PublicKeyReport) string {
	return certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)
}

// isDTLS is true for a report made by the DTLS scanner, whose versions are
// named "DTLS 1.2" and so on.
func isDTLS(report *tlsreport.Report) bool {
	for _, version := range report.ProtocolVersions {
		if strings.HasPrefix(version.Version, "DTLS ") {
			return true
		}
	}
	return false
}

// TLSIdentity writes the identity rows of a TLS report: the server
// name sent, if any, and any rows of another protocol around it (more).
func TLSIdentity(d subject.Drawing, report *tlsreport.Report, more [][]string) {
	rows := more
	if report != nil && report.ServerNameSent != "" {
		rows = append(rows, []string{"Server name sent:", report.ServerNameSent})
	}
	if len(rows) > 0 {
		d.Gap()
		d.Table(0, rows)
	}
}

// TLSDetails writes the detail sections of a TLS report, from
// PROTOCOL VERSIONS to CERTIFICATES.
func TLSDetails(d subject.Drawing, report *tlsreport.Report, v *judgement.Report) {
	// Protocol versions. Only supported versions are classified. The report
	// holds them oldest first; they are shown newest first, like the other
	// sections.
	d.Section("PROTOCOL VERSIONS", "")
	rows := [][]string{}
	for i := len(report.ProtocolVersions) - 1; i >= 0; i-- {
		version := report.ProtocolVersions[i]
		rows = append(rows, []string{version.Version, d.YesNo(version.Supported), d.VerdictCell(v.Of(tlsreport.PartVersion, version.Version))})
	}
	d.NamedTable(2, []string{"VERSION", "OFFERED", d.VerdictColumn()}, rows)

	// A DTLS report is a TLS one with the versions renamed, so its
	// headings use the DTLS names too, and a DTLS 1.3 section the server
	// has nothing for is left out (few servers offer DTLS 1.3).
	name, older := "TLS", "TLS 1.2 and older"
	dtls := isDTLS(report)
	if dtls {
		name, older = "DTLS", "DTLS 1.2 and older"
	}

	// Key exchange.
	d.Section("KEY EXCHANGE", "")
	if !dtls || len(report.KeyExchange.TLS13Groups) > 0 {
		d.Subheading(name + " 1.3 groups")
		orderNote(d, report.KeyExchange.TLS13GroupsPreference)
		rows = [][]string{}
		for _, group := range report.KeyExchange.TLS13Groups {
			rows = append(rows, []string{group.Name, group.Type, group.ID, d.VerdictCell(v.Of(tlsreport.PartTLS13Group, group.Name))})
		}
		d.NamedTable(4, []string{"NAME", "TYPE", "ID", d.VerdictColumn()}, rows)
	}

	d.Subheading(older + ": ECDHE curves")
	orderNote(d, report.KeyExchange.LegacyECDHECurvesPreference)
	rows = [][]string{}
	for _, curve := range report.KeyExchange.LegacyECDHECurves {
		rows = append(rows, []string{curve.Name, curve.ID, d.VerdictCell(v.Of(tlsreport.PartECDHECurve, curve.Name))})
	}
	d.NamedTable(4, []string{"NAME", "ID", d.VerdictColumn()}, rows)

	d.Subheading(older + ": DHE prime sizes")
	rows = [][]string{}
	for _, group := range report.KeyExchange.LegacyDHEGroups {
		rows = append(rows, []string{fmt.Sprintf("%d bits", group.Bits), d.VerdictCell(v.Of(tlsreport.PartDHEGroup, tlsreport.DHEGroupItem(group.Bits)))})
	}
	d.NamedTable(4, []string{"SIZE", d.VerdictColumn()}, rows)

	d.Subheading(older + ": other")
	d.Table(4, [][]string{
		{"RSA key transport (no forward secrecy):", d.YesNo(report.KeyExchange.LegacyRSAKeyTransport)},
	})

	// Cipher suites, one table per version.
	d.Section("CIPHER SUITES", "")
	if len(report.CipherSuites) == 0 {
		d.Note("(none found)")
	}
	for _, listing := range report.CipherSuites {
		d.Subheading(listing.Version)
		orderNote(d, listing.Preference)
		rows = [][]string{}
		for _, suite := range listing.Suites {
			rows = append(rows, []string{suite.Name, suite.KeyExchange, suite.Authentication, suite.ID, d.VerdictCell(v.Of(tlsreport.PartCipherSuite, tlsreport.CipherSuiteItem(listing.Version, suite.Name)))})
		}
		d.NamedTable(4, []string{"NAME", "KEY EXCHANGE", "AUTHENTICATION", "ID", d.VerdictColumn()}, rows)
	}

	// Signature schemes.
	d.Section("SIGNATURE SCHEMES", "")
	d.Note(signatureNote(report.SignatureSchemes.TLS13))
	if !dtls || len(report.SignatureSchemes.TLS13) > 0 {
		d.Subheading(name + " 1.3")
		d.NamedTable(4, []string{"NAME", "ID", d.VerdictColumn()}, schemeRows(d, report.SignatureSchemes.TLS13, v, tlsreport.PartTLS13SignatureScheme))
	}
	d.Subheading(name + " 1.2")
	d.NamedTable(4, []string{"NAME", "ID", d.VerdictColumn()}, schemeRows(d, report.SignatureSchemes.TLS12, v, tlsreport.PartTLS12SignatureScheme))

	// Certificates.
	d.Section("CERTIFICATES", "")
	if len(report.Certificates) == 0 {
		d.Note("(none found)")
	}
	for i, certificate := range report.Certificates {
		writeCertificate(d, i+1, certificate, v)
	}
}

// writeCertificate writes the details of one certificate and its chain.
func writeCertificate(d subject.Drawing, number int, certificate tlsreport.CertificateReport, v *judgement.Report) {
	d.Subheading(fmt.Sprintf("Certificate %d", number))

	trusted := "yes"
	if !certificate.TrustedBySystem {
		trusted = "no: " + untrustedReason(certificate.VerificationError)
	}
	d.Table(4, [][]string{
		{"Subject:", d.NoneIfEmpty(certificate.Subject)},
		{"Issuer:", d.NoneIfEmpty(certificate.Issuer)},
		{"Host names:", d.NoneIfEmpty(strings.Join(certificate.DNSNames, ", "))},
		{"Valid:", formatDate(certificate.NotBefore) + " to " + formatDate(certificate.NotAfter)},
		{"Public key:", describeKey(certificate.PublicKey) + d.VerdictSuffix(v.Of(tlsreport.PartEndEntityKey, certificate.SHA256Fingerprint))},
		{"Signed with:", signatureDescription(d, certificate.SignatureAlgorithm, certificate.IssuerKey, certificate.Subject == certificate.Issuer,
			v.Of(tlsreport.PartEndEntitySignature, certificate.SHA256Fingerprint))},
		{"SHA-256:", certificate.SHA256Fingerprint},
		{"Issuer found:", issuerFound(certificate.IssuerMatch, certificate.Subject == certificate.Issuer)},
		{"Key identifiers:", keyIdentifiers(d, certificate.SubjectKeyID, certificate.AuthorityKeyID)},
		{"Trusted:", trusted},
		{"Seen during:", strings.Join(certificate.SeenDuring, "; ")},
	})

	if len(certificate.Chain) > 0 {
		d.Label(4, "Rest of the chain (certificate authorities):")
		rows := [][]string{}
		for _, link := range certificate.Chain {
			subject := link.Subject
			if link.FromTrustStore {
				subject += " [root from this machine's trust store, not sent by the server]"
			}
			if link.IssuerMatch == tlsreport.IssuerMatchName {
				subject += " [issuer matched by " + tlsreport.IssuerMatchName + "]"
			}
			if link.Subject != link.Issuer && link.IssuerFingerprint == "" {
				subject += " [issuer not known: not sent, and not in this machine's trust store]"
			}
			rows = append(rows, []string{
				subject,
				describeKey(link.PublicKey) + d.VerdictSuffix(v.Of(link.KeyPart(), link.SHA256Fingerprint)),
				signatureDescription(d, link.SignatureAlgorithm, link.IssuerKey, link.Subject == link.Issuer,
					v.Of(tlsreport.PartIntermediateSignature, link.SHA256Fingerprint)),
				formatDate(link.NotAfter),
			})
		}
		d.NamedTable(6, []string{"CERTIFICATE AUTHORITY", "KEY", "SIGNED USING", "EXPIRES"}, rows)
	}
}

// signatureDescription describes the signature on a certificate: the
// algorithm, the key that made it if known, and its classification. A
// self-signed certificate's signature on itself is not classified, and
// says so.
func signatureDescription(d subject.Drawing, algorithm string, issuerKey *certinfo.PublicKeyReport, selfSigned bool, verdict judgement.Verdict) string {
	if selfSigned {
		return certinfo.SignatureName(algorithm) + " (self-signed: the signature is not relied on, so not classified)"
	}
	return certinfo.SignatureText(algorithm, issuerKey) + d.VerdictSuffix(verdict)
}

// untrustedReason says in plain words why a certificate is not trusted.
// The reason is Go's error message ("x509: certificate signed by unknown
// authority"), which the JSON report keeps as it is; the common ones are
// reworded here, and any other loses only its "x509: " prefix.
func untrustedReason(goError string) string {
	switch {
	case strings.Contains(goError, "signed by unknown authority"):
		return "it does not lead to a certificate authority this machine trusts"
	case strings.Contains(goError, "has expired or is not yet valid"):
		return "it has expired or is not yet valid"
	case strings.HasPrefix(goError, "x509: certificate is valid for "):
		return "it is issued for " + strings.TrimPrefix(goError, "x509: certificate is valid for ")
	}
	return strings.TrimPrefix(goError, "x509: ")
}

// issuerFound says whether, and how, the certificate that signed this
// one was found among those the server sent and this machine's roots.
func issuerFound(match string, selfSigned bool) string {
	switch {
	case selfSigned:
		return "(self-signed)"
	case match == "":
		return "no: not sent, and not in this machine's trust store"
	}
	return "yes, " + match
}

// keyIdentifiers shows a certificate's key identifiers (hex).
func keyIdentifiers(d subject.Drawing, subject, authority string) string {
	return "subject " + d.NoneIfEmpty(subject) + ", authority " + d.NoneIfEmpty(authority)
}

// signatureNote says in one sentence what the signature schemes mean. A
// server can only sign with the key in its own certificate, so a
// post-quantum signature needs a post-quantum (ML-DSA or SLH-DSA)
// certificate. A classical certificate does not matter for harvest now,
// decrypt later (HNDL): only the key exchange does. The TLS 1.3 list is
// used because only TLS 1.3 can offer one.
func signatureNote(tls13 []tlsreport.SchemeReport) string {
	kinds := subject.SignatureKinds(judgement.Trust{}, tls13) // what is there, whether or not it is trusted
	switch {
	case kinds.Any() && kinds.Classical:
		return "Post-quantum certificate presented; classical signatures are also accepted."
	case kinds.Any():
		return "Post-quantum certificate presented."
	}
	return "No post-quantum certificate presented. This does not matter for harvest now, decrypt later, which only the key exchange prevents."
}

// schemeRows makes the rows of a table of signature schemes, with their
// verdicts from v, judged in the given part.
func schemeRows(d subject.Drawing, schemes []tlsreport.SchemeReport, v *judgement.Report, part string) [][]string {
	rows := [][]string{}
	for _, scheme := range schemes {
		rows = append(rows, []string{scheme.Name, scheme.ID, d.VerdictCell(v.Of(part, scheme.Name))})
	}
	return rows
}

// note writes a short line of explanation under a heading, such as
// "(none found)".
// orderNote says whose order a list of groups or curves is in (see
// tlsscan.CipherSuiteListing.Preference), for a list of cipher suites, groups
// or curves.
func orderNote(d subject.Drawing, preference string) {
	switch preference {
	case tlsreport.PreferenceServer:
		d.Note("The server enforces its own order: this is its preference.")
	case tlsreport.PreferenceClient:
		d.Note("The server follows the client's order: Clavesight offered best to worst.")
	}
}

// SchemeTable writes a table of signature schemes, with their verdicts
// from v, judged in the given part.
func SchemeTable(d subject.Drawing, indent int, schemes []tlsreport.SchemeReport, v *judgement.Report, part string) {
	d.NamedTable(indent, []string{"NAME", "ID", d.VerdictColumn()}, schemeRows(d, schemes, v, part))
}
