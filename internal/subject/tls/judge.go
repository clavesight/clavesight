package tls

// Judging a TLS report: every protocol version, key exchange group, signature
// scheme, cipher suite and certificate is classified, and noted for the
// summary lists. The TLS report is the one many subjects share (a plain
// server, STARTTLS, QUIC, DTLS, OpenVPN, VNC and SQL Server all produce
// one), so this is written once, here, and each of them calls it.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the protocol's name: the key of its verdicts in the JSON, and
// the name a policy file gives its algorithm rules under.
const Name = "tls"

// BestFirst is the order the findings are listed in, whatever order the
// server sent its lists in.
func BestFirst() []string { return tlsreport.BestFirst() }

// JudgeReport classifies everything in a TLS report: c classifies, f
// records. It never changes the report.
func JudgeReport(report *tlsreport.Report, c subject.Classifier, f subject.ServerFindings) {
	JudgeWith(report, FallbackOf(report.KeyExchange, c), c, f)
}

// FallbackOf says whether the classical key exchange a server accepts, and
// TLS 1.2, are only a fallback (see subject.Fallback). In TLS 1.3 the server
// chooses the group, either by its own order or by the client's.
func FallbackOf(kex tlsreport.KeyExchangeReport, c subject.Classifier) subject.Fallback {
	groups := exchanges(kex.TLS13Groups)
	switch any := subject.FallbackIfAny(c, Name, groups); {
	case any == subject.NotFallback:
		return any // no post-quantum group at all
	case kex.TLS13GroupsPreference == tlsreport.PreferenceClient:
		return any
	case kex.TLS13GroupsPreference == tlsreport.PreferenceServer, kex.TLS13GroupsPreference == tlsreport.PreferenceUnknownFirst:
		return subject.FallbackInOrder(c, Name, groups)
	case !slices.ContainsFunc(kex.TLS13Groups, func(g tlsreport.GroupReport) bool { return !g.IsPostQuantum() }):
		return any // only post-quantum groups, so any order gives one
	}
	return subject.FallbackUnknown
}

// exchanges is a list of groups as subject.Fallback's functions take it.
func exchanges(groups []tlsreport.GroupReport) []subject.Exchange {
	list := make([]subject.Exchange, 0, len(groups))
	for _, group := range groups {
		list = append(list, subject.Exchange{Name: group.Name, Primitives: group.Primitives})
	}
	return list
}

// SuitePrimitives are the primitives a cipher suite is judged by: all but the
// kind of key that signs its handshake (RSA or ECDSA). That key is the one in
// the certificate, and is judged once, there. With RSA key transport the RSA
// key does the key exchange itself, so it stays. A DSA key, or no
// authentication at all, is a weakness of the suite whatever the certificate.
func SuitePrimitives(primitives []string) []string {
	if slices.Contains(primitives, "RSA-key-transport") {
		return primitives
	}
	return slices.DeleteFunc(slices.Clone(primitives), func(p string) bool { return p == "RSA" || p == "ECDSA" })
}

// JudgeWith is JudgeReport for a report whose groups are kept elsewhere, so
// that the caller says whether classical key exchange is a fallback.
func JudgeWith(report *tlsreport.Report, fallback subject.Fallback, c subject.Classifier, f subject.ServerFindings) {
	classify := func(use, category, name string, primitives []string) judgement.Verdict {
		verdict := c.ClassifyAs(Name, use, name, primitives)
		f.Note(category, name, verdict)
		return verdict
	}
	// classical is classify for what may be classical key exchange.
	classical := func(use, category, name string, primitives []string) judgement.Verdict {
		verdict := fallback.Classify(c, Name, use, name, primitives)
		if category == "Protocol version" {
			verdict = withoutOwnName(verdict, primitives)
		}
		f.Note(category, name, verdict)
		return verdict
	}

	// A DTLS report (versions named "DTLS 1.2") words its findings for DTLS.
	name := "TLS"
	for _, v := range report.ProtocolVersions {
		if strings.HasPrefix(v.Version, "DTLS ") {
			name = "DTLS"
		}
	}

	// Only versions the server supports are classified.
	for i := range report.ProtocolVersions {
		v := &report.ProtocolVersions[i]
		if v.Supported {
			verdict := classical("", "Protocol version", v.Version, v.Primitives)
			f.Judge(tlsreport.PartVersion, v.Version, verdict)
		}
	}

	failed := map[string]bool{} // the groups the policy fails
	for i := range report.KeyExchange.TLS13Groups {
		g := &report.KeyExchange.TLS13Groups[i]
		verdict := classical(subject.UseKeyExchange, name+" 1.3 key exchange group", g.Name, g.Primitives)
		f.Judge(tlsreport.PartTLS13Group, g.Name, verdict)
		failed[g.Name] = verdict.Classification == judgement.NonCompliant
	}
	notePreferredClassicalGroup(f, name, report.KeyExchange, failed)
	for i := range report.KeyExchange.LegacyECDHECurves {
		g := &report.KeyExchange.LegacyECDHECurves[i]
		verdict := classical(subject.UseKeyExchange, name+" 1.2 ECDHE curve", g.Name, g.Primitives)
		f.Judge(tlsreport.PartECDHECurve, g.Name, verdict)
	}
	for i := range report.KeyExchange.LegacyDHEGroups {
		g := &report.KeyExchange.LegacyDHEGroups[i]
		verdict := classical(subject.UseKeyExchange, name+" 1.2 DHE group", fmt.Sprintf("%d-bit prime", g.Bits), g.Primitives)
		f.Judge(tlsreport.PartDHEGroup, tlsreport.DHEGroupItem(g.Bits), verdict)
	}

	for i := range report.SignatureSchemes.TLS13 {
		s := &report.SignatureSchemes.TLS13[i]
		verdict := classify(subject.UseEndEntity, name+" 1.3 signature scheme", s.Name, s.Primitives)
		f.Judge(tlsreport.PartTLS13SignatureScheme, s.Name, verdict)
	}
	for i := range report.SignatureSchemes.TLS12 {
		s := &report.SignatureSchemes.TLS12[i]
		// The policy sees the full name, which may say what the scheme
		// means in TLS 1.2 ("ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with
		// SHA-256, using the server's P-384 key)"), so that a rule can
		// tell it from the TLS 1.3 scheme. The finding already says
		// "TLS 1.2", and the reason names the curve, so it shows the
		// scheme's own name only.
		verdict := c.ClassifyAs(Name, subject.UseEndEntity, s.Name, s.Primitives)
		shortName, _, _ := strings.Cut(s.Name, " (TLS 1.2:")
		f.Note(name+" 1.2 signature scheme", shortName, verdict)
		f.Judge(tlsreport.PartTLS12SignatureScheme, s.Name, verdict)
	}

	for i := range report.CipherSuites {
		listing := &report.CipherSuites[i]
		for j := range listing.Suites {
			s := &listing.Suites[j]
			verdict := classical("", listing.Version+" cipher suite", s.Name, SuitePrimitives(s.Primitives))
			f.Judge(tlsreport.PartCipherSuite, tlsreport.CipherSuiteItem(listing.Version, s.Name), verdict)
		}
	}

	// Certificates. Each certificate is classified, key and signature, by
	// the role it plays in the chain: the server's own as end-entity, the
	// others as intermediate or root certificate authorities. A
	// self-signed certificate (a root, or a server certificate that signs
	// itself) is trusted because it is in a trust store (or because a
	// client was told to trust it), not because of its signature, so that
	// signature is not classified: a SHA-1 signature on a root, for
	// example, does no harm. The key that made a signature is not part of
	// the signature's classification; it is classified on its own
	// certificate.
	for i := range report.Certificates {
		cert := &report.Certificates[i]
		where := "certificate " + certificateName(cert.Subject, cert.DNSNames, cert.SHA256Fingerprint)

		key := &cert.PublicKey
		verdict := classify(subject.UseEndEntity, "Certificate key", certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)+" in "+where,
			certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
		f.Judge(tlsreport.PartEndEntityKey, cert.SHA256Fingerprint, verdict)

		if cert.Subject != cert.Issuer {
			verdict = classify(subject.UseEndEntity, "Certificate signature", certinfo.SignatureText(cert.SignatureAlgorithm, cert.IssuerKey)+" on "+where,
				certinfo.CertificateSignaturePrimitives(cert.SignatureAlgorithm))
			f.Judge(tlsreport.PartEndEntitySignature, cert.SHA256Fingerprint, verdict)
		}

		for j := range cert.Chain {
			link := &cert.Chain[j]
			isRoot := link.Subject == link.Issuer
			use, where := subject.UseCertificateAuthorityIntermediate, "intermediate CA certificate "
			if isRoot {
				use, where = subject.UseCertificateAuthorityRoot, "root CA certificate "
			}
			where += certificateName(link.Subject, nil, link.SHA256Fingerprint)
			if link.FromTrustStore {
				where += " (from the scanning machine's trust store)"
			}

			key := &link.PublicKey
			verdict := classify(use, "Certificate key", certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)+" in "+where,
				certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
			f.Judge(link.KeyPart(), link.SHA256Fingerprint, verdict)

			if !isRoot {
				verdict = classify(use, "Certificate signature", certinfo.SignatureText(link.SignatureAlgorithm, link.IssuerKey)+" on "+where,
					certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
				f.Judge(tlsreport.PartIntermediateSignature, link.SHA256Fingerprint, verdict)
			}
		}
	}
}

// certificateName names a certificate for a finding: its subject, else
// its first host name, else the start of its fingerprint.
// Many certificates now have an empty subject (Let's Encrypt has stopped
// filling it in), hence the fallbacks.
func certificateName(subject string, dnsNames []string, fingerprint string) string {
	switch {
	case subject != "":
		return subject
	case len(dnsNames) > 0:
		return "for " + dnsNames[0]
	case len(fingerprint) > 16:
		return "with SHA-256 " + fingerprint[:16] + "..."
	}
	return "(no name)"
}

// withoutOwnName takes the primitive's name off the front of a reason when
// the item is that primitive alone. A protocol version is one: "TLS 1.2"
// has the single primitive "TLS-1.2", so "TLS 1.2 (TLS-1.2: no post-quantum
// key exchange)" would say the same name twice.
func withoutOwnName(verdict judgement.Verdict, primitives []string) judgement.Verdict {
	if len(primitives) != 1 {
		return verdict
	}
	reasons := slices.Clone(verdict.Reasons)
	for i := range reasons {
		reasons[i].Primitives = []string{}
	}
	return judgement.Verdict{Classification: verdict.Classification, Reasons: reasons}
}

// notePreferredClassicalGroup records a finding if the server enforces its
// own order of groups and puts a classical group above a post-quantum one it
// also accepts: a client that offers both is then likely to be given the
// classical group, so the post-quantum one protects nothing. (If the server
// follows the client's order, the client's own first choice wins, so there is
// nothing to say. Nor is there if the policy fails the post-quantum group
// itself.) The groups are listed in the server's order in that case.
func notePreferredClassicalGroup(f subject.ServerFindings, name string, kex tlsreport.KeyExchangeReport, failed map[string]bool) {
	groups := kex.TLS13Groups
	if kex.TLS13GroupsPreference != tlsreport.PreferenceServer || len(groups) < 2 || groups[0].IsPostQuantum() {
		return
	}
	for _, group := range groups[1:] {
		if group.IsPostQuantum() && !failed[group.Name] {
			line := fmt.Sprintf("%s 1.3 key exchange preference: %s is preferred to %s (the server enforces its own order, so a post-quantum client is likely to be given the classical group)", name, groups[0].Name, group.Name)
			f.NoteLine(name+" 1.3 key exchange preference", groups[0].Name, line)
			return
		}
	}
}
