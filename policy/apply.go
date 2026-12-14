package policy

// This file applies a policy to the scan reports: it fills in the
// classification of every algorithm, certificate and key found, and builds
// the "non-compliant" and "not covered by policy" summary lists.
//
// The scanners themselves only report facts (including each algorithm's
// primitives). All judgement happens here.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/certinfo"
	"github.com/clavesight/clavesight/pqc"
	"github.com/clavesight/clavesight/report/ikereport"
	"github.com/clavesight/clavesight/report/judgement"
	"github.com/clavesight/clavesight/report/netreport"
	"github.com/clavesight/clavesight/report/oraclereport"
	"github.com/clavesight/clavesight/report/pptpreport"
	"github.com/clavesight/clavesight/report/sshreport"
	"github.com/clavesight/clavesight/report/tlsreport"
	"github.com/clavesight/clavesight/report/vncreport"
)

// findings collects the summary lists while a report is being classified.
type findings struct {
	// judged is the judgement being made: each verdict, by part and item.
	judged *judgement.Report

	recommended  []finding
	acceptable   []finding
	nonCompliant []finding
	notCovered   []string
	quantum      bool // a verdict gave QuantumReason, so the report needs QuantumNote

	// rank gives each name the scanner knows its place in the scanner's
	// best-first list (see rankedFindings), so the summary lists are best
	// first whatever order the client or server sent. Nil for reports
	// with nothing to put in order: their findings keep the order found.
	rank map[string]int

	// kinds gives each category its place: the order the categories were
	// first found in, whatever the verdict. Every summary list uses it, so
	// the kinds come in the same order in each (see bestFirst).
	kinds map[string]int
}

// rankedFindings starts the findings of a report whose scanner has a
// best-first list of names (ikescan.BestFirst, tlsscan.BestFirst,
// sshscan.BestFirst). A name listed twice keeps its first place.
func rankedFindings(bestFirst []string) *findings {
	f := &findings{judged: &judgement.Report{}, rank: map[string]int{}}
	for i, name := range bestFirst {
		if _, seen := f.rank[name]; !seen {
			f.rank[name] = i
		}
	}
	return f
}

// rankOf gives a name's place in the best-first list. A name with more
// after it in brackets ("ecdsa_secp256r1_sha256 (TLS 1.2: ...)") is
// looked up without them. A name not in the list (a certificate, an
// algorithm the scanner has no table entry for) goes after all the others.
func (f *findings) rankOf(name string) int {
	if place, found := f.rank[name]; found {
		return place
	}
	base, _, _ := strings.Cut(name, " (")
	if place, found := f.rank[base]; found {
		return place
	}
	return len(f.rank)
}

// finding is one result for the summary lists, kept apart until the summary is made
// so that several of one kind can be reported together.
type finding struct {
	category string
	name     string
	line     string // the finding on its own: "category: name (reason)"
	reason   string // the reason, for grouping (see groupReason)
	rank     int    // its place in the scanner's best-first list (see rankOf)
}

// QuantumReason is the reason the built-in policy gives each primitive that
// is broken by a quantum computer, and the reason given for a group of
// findings that fail only for that. A test checks that the two agree, so a
// finding reads the same alone or in a group.
const QuantumReason = "quantum-vulnerable"

// NoPostQuantumReason is the reason given for anything that cannot use a
// post-quantum key exchange at all: TLS 1.2, and in the host scan software
// without ML-KEM (an old OpenSSL, Java before 27, a Go program that offers
// none). One short wording, as for QuantumReason; the host report's
// CRYPTOGRAPHY FOUND table gives each one's detail in its WHY column.
const NoPostQuantumReason = "no post-quantum key exchange"

// QuantumNote explains QuantumReason, in the notes of a report that has it.
const QuantumNote = "quantum-vulnerable: broken by a quantum computer (Shor's algorithm). Replace key exchange with ML-KEM, and signatures and certificates with ML-DSA or SLH-DSA."

// note records a verdict in the summary lists if it needs attention.
// category says what kind of thing it is, for example "Cipher suite".
func (f *findings) note(category string, name string, verdict Verdict) {
	line := category + ": " + name
	if verdict.Reason != "" {
		line += " (" + verdict.Reason + ")"
	}
	if strings.Contains(verdict.Reason, QuantumReason) {
		f.quantum = true
	}
	f.noteKind(category)
	item := finding{category, name, line, verdict.Reason, f.rankOf(name)}
	switch verdict.Classification {
	case Recommended:
		f.recommended = addFinding(f.recommended, item)
	case Acceptable:
		f.acceptable = addFinding(f.acceptable, item)
	case NonCompliant:
		f.nonCompliant = addFinding(f.nonCompliant, item)
	case Unclassified:
		f.notCovered = appendOnce(f.notCovered, line)
	}
}

// noteKind gives a category its place in f.kinds, if it has none yet.
func (f *findings) noteKind(category string) {
	if f.kinds == nil {
		f.kinds = map[string]int{}
	}
	if _, seen := f.kinds[category]; !seen {
		f.kinds[category] = len(f.kinds)
	}
}

// addFinding adds a finding to a list, unless the same line is there already.
func addFinding(list []finding, new finding) []finding {
	for _, existing := range list {
		if existing.line == new.line {
			return list
		}
	}
	return append(list, new)
}

// compliantLines makes the summary of the good findings: the recommended
// ones first, then the acceptable ones, grouped as nonCompliantLines groups
// its findings. Each line says which of the two it is, with the reason if
// the policy gives one: "Key exchange: mlkem768x25519-sha256 (recommended)",
// "2 key exchanges: sntrup761x25519-sha512, ... (acceptable; sntrup761:
// post-quantum, but not NIST-standardised)".
func (f *findings) compliantLines() []string {
	lines := []string{}
	for _, list := range []struct {
		word     string
		findings []finding
	}{{Recommended, f.recommended}, {Acceptable, f.acceptable}} {
		// The verdict goes in front of the reason, so that the line reads
		// alike alone or in a group.
		labelled := []finding{}
		for _, item := range list.findings {
			reason := list.word
			if item.reason != "" {
				reason += "; " + item.reason
			}
			labelled = append(labelled, finding{item.category, item.name, item.category + ": " + item.name + " (" + reason + ")", reason, item.rank})
		}
		lines = append(lines, groupedLines(f.bestFirst(labelled))...)
	}
	return lines
}

// nonCompliantLines makes the summary of non-compliant findings. Two or more
// findings of one category for the same reason become one line, so that a
// server's thirty cipher suites do not bury the findings that need a
// different fix: "4 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_GCM_SHA384,
// ... (RSA-key-transport: no forward secrecy; quantum-vulnerable)". The
// full list stays in the report itself, where each item has its own verdict.
func (f *findings) nonCompliantLines() []string {
	return groupedLines(f.bestFirst(f.nonCompliant))
}

// bestFirst puts findings in the order the summary lists them: each kind
// (category) together, the kinds in the order they were first found in the
// report (f.kinds, the same in every list), and within a kind best first
// by the scanner's list (see rankOf). Findings
// that rank the same, such as the certificates, keep the order they were
// found in. Without this, a client report's findings would follow the
// client's own order of preference, which is a fact for the report's
// detail sections but makes the summary hard to read.
func (f *findings) bestFirst(list []finding) []finding {
	// Every finding's kind has a place (note and
	// notePreferredClassicalGroup give it one); this is only a safeguard.
	kindOf := func(category string) int {
		if place, found := f.kinds[category]; found {
			return place
		}
		return len(f.kinds)
	}
	sorted := append([]finding{}, list...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if kindOf(a.category) != kindOf(b.category) {
			return kindOf(a.category) < kindOf(b.category)
		}
		return a.rank < b.rank
	})
	return sorted
}

// groupedLines makes one line for each finding, or for each group of two or
// more findings of one category that share a reason (see groupReason), in
// the order of the list (bestFirst): a group goes where its first, and so
// best, member is.
func groupedLines(list []finding) []string {
	lines := []string{}
	for i, first := range list {
		var names []string
		isFirst := true
		for j, other := range list {
			if other.category == first.category && groupReason(other.reason) == groupReason(first.reason) {
				names = append(names, other.name)
				if j < i {
					isFirst = false // already reported at its first member
				}
			}
		}
		switch {
		case !isFirst:
		case len(names) == 1:
			lines = append(lines, first.line)
		default:
			// The count goes first, in words a reader needs no key for:
			// "10 TLS 1.3 key exchange groups: x25519, ... (reason)".
			line := fmt.Sprintf("%d %s: %s", len(names), pluralCategory(first.category), strings.Join(names, ", "))
			if reason := groupReason(first.reason); reason != "" {
				line += " (" + reason + ")"
			}
			lines = append(lines, line)
		}
	}
	return lines
}

// pluralCategory gives a category's name as it reads after a number:
// "Key exchange" becomes "key exchanges", "TLS 1.2 cipher suite" becomes
// "TLS 1.2 cipher suites". The first letter goes to lower case unless the
// name starts with an abbreviation (TLS, IKE, PRF), which keeps its
// capitals. Most names only need an "s"; the few that do not are listed.
func pluralCategory(category string) string {
	irregular := map[string]string{
		"Encryption":     "encryption algorithms",
		"Integrity":      "integrity algorithms",
		"Signature hash": "signature hashes",
	}
	if plural, found := irregular[category]; found {
		return plural
	}
	plural := category + "s"
	// "Key exchange" starts with a capital followed by a small letter, so
	// it is an ordinary word; "TLS ..." and "PRF" are abbreviations.
	if len(plural) >= 2 && plural[1] >= 'a' && plural[1] <= 'z' {
		plural = strings.ToLower(plural[:1]) + plural[1:]
	}
	return plural
}

// groupReason is a finding's reason as a group of findings shares it. The
// classical public-key parts broken by a quantum computer differ from one
// item to the next ("ECDHE, RSA: quantum-vulnerable" for one cipher suite,
// "DHE, RSA: quantum-vulnerable" for the next), so they are named only as
// QuantumReason; every other reason is kept whole. Two cipher suites that
// both use HMAC-SHA-1 then share "quantum-vulnerable; HMAC-SHA-1:
// deprecated", which is true of each of them.
func groupReason(reason string) string {
	parts := strings.Split(reason, "; ")
	for i, part := range parts {
		if strings.HasSuffix(part, ": "+QuantumReason) {
			parts[i] = QuantumReason
		}
	}
	return strings.Join(parts, "; ")
}

// notePreferredClassicalGroup records a finding if the server enforces its
// own order of groups and puts a classical group above a post-quantum one it
// also accepts: a client that offers both is then likely to be given the
// classical group, so the post-quantum one protects nothing. (If the server
// follows the client's order, the client's own first choice wins, so there is
// nothing to say.) The groups are listed in the server's order in that case.
func (f *findings) notePreferredClassicalGroup(name string, kex tlsreport.KeyExchangeReport) {
	groups := kex.TLS13Groups
	if kex.TLS13GroupsPreference != tlsreport.PreferenceServer || len(groups) < 2 || groups[0].IsPostQuantum() {
		return
	}
	for _, group := range groups[1:] {
		if group.IsPostQuantum() {
			line := fmt.Sprintf("%s 1.3 key exchange preference: %s is preferred to %s (the server enforces its own order, so a post-quantum client is likely to be given the classical group)", name, groups[0].Name, group.Name)
			category := name + " 1.3 key exchange preference"
			f.noteKind(category)
			f.nonCompliant = append(f.nonCompliant, finding{category: category, name: groups[0].Name, line: line})
			return
		}
	}
}

// withoutOwnName takes the primitive's name off the front of a reason when
// the item is that primitive alone. A protocol version is one: "TLS 1.2"
// has the single primitive "TLS-1.2", so "TLS 1.2 (TLS-1.2: no post-quantum
// key exchange)" would say the same name twice.
func withoutOwnName(verdict Verdict, primitives []string) Verdict {
	if len(primitives) == 1 {
		verdict.Reason = strings.TrimPrefix(verdict.Reason, primitives[0]+": ")
	}
	return verdict
}

// judge records a verdict in the judgement, by the part and item it is
// about (see package judgement).
func (f *findings) judge(part, item string, verdict Verdict) {
	f.judged.Add(part, item, verdict)
}

// finish fills in the judgement's summary lists and notes, and returns it.
func (f *findings) finish() *judgement.Report {
	f.judged.Compliant = orEmpty(f.compliantLines())
	f.judged.NonCompliant = orEmpty(f.nonCompliantLines())
	f.judged.NotCovered = orEmpty(f.notCovered)
	if f.quantum {
		f.judged.Notes = []string{QuantumNote}
	}
	return f.judged
}

// addNotes adds the explanation of "quantum-vulnerable" to a report's notes,
// if the report uses it.
func (f *findings) addNotes(notes []string) []string {
	if f.quantum {
		return appendOnce(notes, QuantumNote)
	}
	return notes
}

// appendOnce adds an item to a list unless it is already there.
func appendOnce(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

// ApplyTLS classifies everything in a TLS report.
func (p *Policy) ApplyTLS(report *tlsreport.Report) *judgement.Report {
	f := rankedFindings(tlsreport.BestFirst())
	classify := func(use, category, name string, primitives []string) Verdict {
		verdict := p.ClassifyAs(ProtocolTLS, use, name, primitives)
		if category == "Protocol version" {
			verdict = withoutOwnName(verdict, primitives)
		}
		f.note(category, name, verdict)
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
			verdict := classify("", "Protocol version", v.Version, v.Primitives)
			v.Classification, v.Reason = verdict.Classification, verdict.Reason
			f.judge(tlsreport.PartVersion, v.Version, verdict)
		}
	}

	for i := range report.KeyExchange.TLS13Groups {
		g := &report.KeyExchange.TLS13Groups[i]
		verdict := classify(UseKeyExchange, name+" 1.3 key exchange group", g.Name, g.Primitives)
		g.Classification, g.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartTLS13Group, g.Name, verdict)
	}
	f.notePreferredClassicalGroup(name, report.KeyExchange)
	for i := range report.KeyExchange.LegacyECDHECurves {
		g := &report.KeyExchange.LegacyECDHECurves[i]
		verdict := classify(UseKeyExchange, name+" 1.2 ECDHE curve", g.Name, g.Primitives)
		g.Classification, g.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartECDHECurve, g.Name, verdict)
	}
	for i := range report.KeyExchange.LegacyDHEGroups {
		g := &report.KeyExchange.LegacyDHEGroups[i]
		verdict := classify(UseKeyExchange, name+" 1.2 DHE group", fmt.Sprintf("%d-bit prime", g.Bits), g.Primitives)
		g.Classification, g.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartDHEGroup, tlsreport.DHEGroupItem(g.Bits), verdict)
	}

	for i := range report.SignatureSchemes.TLS13 {
		s := &report.SignatureSchemes.TLS13[i]
		verdict := classify(UseEndEntity, name+" 1.3 signature scheme", s.Name, s.Primitives)
		s.Classification, s.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartTLS13SignatureScheme, s.Name, verdict)
	}
	for i := range report.SignatureSchemes.TLS12 {
		s := &report.SignatureSchemes.TLS12[i]
		// The policy sees the full name, which may say what the scheme
		// means in TLS 1.2 ("ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with
		// SHA-256, using the server's P-384 key)"), so that a rule can
		// tell it from the TLS 1.3 scheme. The finding already says
		// "TLS 1.2", and the reason names the curve, so it shows the
		// scheme's own name only.
		verdict := p.ClassifyAs(ProtocolTLS, UseEndEntity, s.Name, s.Primitives)
		shortName, _, _ := strings.Cut(s.Name, " (TLS 1.2:")
		f.note(name+" 1.2 signature scheme", shortName, verdict)
		s.Classification, s.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartTLS12SignatureScheme, s.Name, verdict)
	}

	for i := range report.CipherSuites {
		listing := &report.CipherSuites[i]
		for j := range listing.Suites {
			s := &listing.Suites[j]
			verdict := classify("", listing.Version+" cipher suite", s.Name, s.Primitives)
			s.Classification, s.Reason = verdict.Classification, verdict.Reason
			f.judge(tlsreport.PartCipherSuite, tlsreport.CipherSuiteItem(listing.Version, s.Name), verdict)
		}
	}

	// Certificates. Each certificate is classified, key and signature, by
	// the role it plays in the chain (see policy.go): the server's own as
	// end-entity, the others as intermediate or root certificate
	// authorities. A self-signed certificate (a root, or a server
	// certificate that signs itself) is trusted because it is in a trust
	// store (or because a client was told to trust it), not because of
	// its signature, so that signature is not classified: a SHA-1
	// signature on a root, for example, does no harm. The key that made a
	// signature is not part of the signature's classification; it is
	// classified on its own certificate.
	for i := range report.Certificates {
		c := &report.Certificates[i]
		where := "certificate " + certificateName(c.Subject, c.DNSNames, c.SHA256Fingerprint)

		key := &c.PublicKey
		verdict := classify(UseEndEntity, "Certificate key", certinfo.KeyText(key.Algorithm, key.Bits, key.Curve)+" in "+where,
			certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
		key.Classification, key.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartEndEntityKey, c.SHA256Fingerprint, verdict)

		if c.Subject != c.Issuer {
			verdict = classify(UseEndEntity, "Certificate signature", certinfo.SignatureText(c.SignatureAlgorithm, c.IssuerKey)+" on "+where,
				certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
			c.SignatureClass, c.SignatureReason = verdict.Classification, verdict.Reason
			f.judge(tlsreport.PartEndEntitySignature, c.SHA256Fingerprint, verdict)
		}

		for j := range c.Chain {
			link := &c.Chain[j]
			isRoot := link.Subject == link.Issuer
			use, where := UseCertificateAuthorityIntermediate, "intermediate CA certificate "
			if isRoot {
				use, where = UseCertificateAuthorityRoot, "root CA certificate "
			}
			where += certificateName(link.Subject, nil, link.SHA256Fingerprint)
			if link.FromTrustStore {
				where += " (from the scanning machine's trust store)"
			}

			key := &link.PublicKey
			verdict := classify(use, "Certificate key", certinfo.KeyText(key.Algorithm, key.Bits, key.Curve)+" in "+where,
				certinfo.KeyPrimitives(key.Algorithm, key.Bits, key.Curve))
			key.Classification, key.Reason = verdict.Classification, verdict.Reason
			f.judge(link.KeyPart(), link.SHA256Fingerprint, verdict)

			if !isRoot {
				verdict = classify(use, "Certificate signature", certinfo.SignatureText(link.SignatureAlgorithm, link.IssuerKey)+" on "+where,
					certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
				link.SignatureClass, link.SignatureReason = verdict.Classification, verdict.Reason
				f.judge(tlsreport.PartIntermediateSignature, link.SHA256Fingerprint, verdict)
			}
		}
	}

	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

// ApplySSH classifies everything in an SSH report.
func (p *Policy) ApplySSH(report *sshreport.Report) *judgement.Report {
	f := rankedFindings(sshreport.BestFirst())
	classify := func(use, category, name string, primitives []string) Verdict {
		verdict := p.ClassifyAs(ProtocolSSH, use, name, primitives)
		f.note(category, name, verdict)
		return verdict
	}

	for i := range report.KeyExchange {
		a := &report.KeyExchange[i]
		verdict := classify(UseKeyExchange, "Key exchange", a.Name, a.Primitives)
		a.Classification, a.Reason = verdict.Classification, verdict.Reason
		f.judge(sshreport.PartKeyExchange, a.Name, verdict)
	}
	for i := range report.HostKeyAlgorithms {
		a := &report.HostKeyAlgorithms[i]
		verdict := classify(UseEndEntity, "Host key algorithm", a.Name, a.Primitives)
		a.Classification, a.Reason = verdict.Classification, verdict.Reason
		f.judge(sshreport.PartHostKeyAlgorithm, a.Name, verdict)
	}
	applySSHSymmetric(p, f, report.Encryption, report.MAC)
	for i := range report.HostKeys {
		k := &report.HostKeys[i]
		verdict := classify(UseEndEntity, "Host key", certinfo.KeyText(k.Algorithm, k.Bits, k.Curve), certinfo.KeyPrimitives(k.Algorithm, k.Bits, k.Curve))
		k.Classification, k.Reason = verdict.Classification, verdict.Reason
		f.judge(sshreport.PartHostKey, k.SHA256Fingerprint, verdict)

		// An OpenSSH host certificate is signed by a certificate
		// authority's key, which clients trust directly, as a root.
		if c := k.Certificate; c != nil {
			verdict := classify(UseCertificateAuthorityRoot, "Host certificate authority key",
				certinfo.KeyText(c.SigningKeyAlgorithm, c.SigningKeyBits, c.SigningKeyCurve)+" "+c.SigningKeySHA256,
				certinfo.KeyPrimitives(c.SigningKeyAlgorithm, c.SigningKeyBits, c.SigningKeyCurve))
			c.SigningKeyClassification, c.SigningKeyReason = verdict.Classification, verdict.Reason
			f.judge(sshreport.PartHostCAKey, c.SigningKeySHA256, verdict)
		}
	}

	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// applySSHSymmetric classifies the ciphers and MACs of an SSH server or
// client, as "Encryption" and "Integrity" findings (the names IKE uses for
// the same things). Compression is not cryptography and is not classified.
func applySSHSymmetric(p *Policy, f *findings, encryption, macs []sshreport.AlgorithmReport) {
	for _, list := range []struct {
		category   string
		part       string
		algorithms []sshreport.AlgorithmReport
	}{
		{"Encryption", sshreport.PartEncryption, encryption},
		{"Integrity", sshreport.PartMAC, macs},
	} {
		for i := range list.algorithms {
			a := &list.algorithms[i]
			verdict := p.ClassifyAs(ProtocolSSH, "", a.Name, a.Primitives)
			a.Classification, a.Reason = verdict.Classification, verdict.Reason
			f.judge(list.part, a.Name, verdict)
			f.note(list.category, a.Name, verdict)
		}
	}
}

// ---------------------------------------------------------------------------
// Clients (listening mode)
// ---------------------------------------------------------------------------
//
// In listening mode (clavesight -listen) the reports describe what a client
// offered. They use the same primitives and the same "tls" and "ssh"
// algorithm names as the server reports, so one policy covers both.

// ApplyTLSClient classifies everything in a TLS client report.
func (p *Policy) ApplyTLSClient(report *tlsreport.ClientReport) *judgement.Report {
	f := rankedFindings(tlsreport.BestFirst())
	classify := func(use, category, name string, primitives []string) Verdict {
		verdict := p.ClassifyAs(ProtocolTLS, use, name, primitives)
		if category == "Protocol version" {
			verdict = withoutOwnName(verdict, primitives)
		}
		f.note(category, name, verdict)
		return verdict
	}

	for i := range report.ProtocolVersions {
		v := &report.ProtocolVersions[i]
		verdict := classify("", "Protocol version", v.Version, v.Primitives)
		v.Classification, v.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartVersion, v.Version, verdict)
	}
	for i := range report.CipherSuites {
		s := &report.CipherSuites[i]
		verdict := classify("", "Cipher suite", s.Name, s.Primitives)
		s.Classification, s.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartCipherSuite, s.Name, verdict)
	}
	for i := range report.Groups {
		g := &report.Groups[i]
		verdict := classify(UseKeyExchange, "Key exchange group", g.Name, g.Primitives)
		g.Classification, g.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartGroup, g.Name, verdict)
	}
	for i := range report.SignatureSchemes {
		s := &report.SignatureSchemes[i]
		verdict := classify(UseEndEntity, "Signature scheme", s.Name, s.Primitives)
		s.Classification, s.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartSignatureScheme, s.Name, verdict)
	}
	for i := range report.CertificateSignatureSchemes {
		s := &report.CertificateSignatureSchemes[i]
		verdict := classify(UseCertificateAuthority, "Certificate signature scheme", s.Name, s.Primitives)
		s.Classification, s.Reason = verdict.Classification, verdict.Reason
		f.judge(tlsreport.PartCertificateSignatureScheme, s.Name, verdict)
	}

	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ApplySSHClient classifies everything in an SSH client report.
func (p *Policy) ApplySSHClient(report *sshreport.ClientReport) *judgement.Report {
	f := rankedFindings(sshreport.BestFirst())
	for i := range report.KeyExchange {
		a := &report.KeyExchange[i]
		verdict := p.ClassifyAs(ProtocolSSH, UseKeyExchange, a.Name, a.Primitives)
		a.Classification, a.Reason = verdict.Classification, verdict.Reason
		f.judge(sshreport.PartKeyExchange, a.Name, verdict)
		f.note("Key exchange", a.Name, verdict)
	}
	for i := range report.HostKeyAlgorithms {
		a := &report.HostKeyAlgorithms[i]
		verdict := p.ClassifyAs(ProtocolSSH, UseEndEntity, a.Name, a.Primitives)
		a.Classification, a.Reason = verdict.Classification, verdict.Reason
		f.judge(sshreport.PartHostKeyAlgorithm, a.Name, verdict)
		f.note("Host key algorithm", a.Name, verdict)
	}
	applySSHSymmetric(p, f, report.Encryption, report.MAC)
	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ApplyIKEClient classifies everything in an IKE client report. An IKEv1
// client is classified as a whole, as IKEv1 servers are; its offers are
// only listed.
func (p *Policy) ApplyIKEClient(report *ikereport.ClientReport) *judgement.Report {
	f := rankedFindings(ikereport.BestFirst())
	classify := func(use, category, part, item string, a *ikereport.AlgorithmReport) {
		verdict := p.ClassifyAs(ProtocolIKE, use, a.Name, a.Primitives)
		a.Classification, a.Reason = verdict.Classification, verdict.Reason
		f.judge(part, item, verdict)
		f.note(category, a.Name, verdict)
	}

	if report.Version == "IKEv1" {
		verdict := p.Classify(ProtocolIKE, "IKEv1", ikereport.IKEv1Primitives)
		report.IKEv1Class, report.IKEv1Reason = verdict.Classification, verdict.Reason
		f.judge(ikereport.PartIKEv1, ikereport.IKEv1Item, verdict)
		f.note("IKE version", "IKEv1 ("+report.IKEv1Mode+")", verdict)
	}

	for i := range report.Proposals {
		proposal := &report.Proposals[i]
		for _, list := range []struct {
			use        string
			category   string
			part       string
			algorithms []ikereport.AlgorithmReport
		}{
			{"", "Encryption", ikereport.PartProposalEncryption, proposal.Encryption},
			{"", "PRF", ikereport.PartProposalPRF, proposal.PRF},
			{"", "Integrity", ikereport.PartProposalIntegrity, proposal.Integrity},
			{keyExchangeUse(hasPostQuantum(proposal.AdditionalKeyExchanges)), "Key exchange", ikereport.PartProposalKeyExchange, proposal.KeyExchange},
		} {
			for j := range list.algorithms {
				a := &list.algorithms[j]
				classify(list.use, list.category, list.part, ikereport.ProposalItem(proposal.Number, a.Name), a)
			}
		}
		for j := range proposal.AdditionalKeyExchanges {
			round := &proposal.AdditionalKeyExchanges[j]
			for k := range round.Algorithms {
				a := &round.Algorithms[k]
				classify(UseKeyExchange, "Additional key exchange", ikereport.PartProposalAdditionalKeyExchange, ikereport.ProposalItem(proposal.Number, a.Name), a)
			}
		}
	}
	if a := report.KeyExchangeSent; a != nil {
		classify(UseKeyExchange, "Key exchange", ikereport.PartKeyExchangeSent, a.Name, a)
	}
	for i := range report.SignatureHashes {
		a := &report.SignatureHashes[i]
		classify(UseEndEntity, "Signature hash", ikereport.PartSignatureHash, a.Name, a)
	}

	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ---------------------------------------------------------------------------
// IKE
// ---------------------------------------------------------------------------

// ApplyIKE classifies everything in an IKE report.
func (p *Policy) ApplyIKE(report *ikereport.Report) *judgement.Report {
	f := rankedFindings(ikereport.BestFirst())

	if report.IKEv1Detected {
		verdict := p.Classify(ProtocolIKE, "IKEv1", ikereport.IKEv1Primitives)
		report.IKEv1Class, report.IKEv1Reason = verdict.Classification, verdict.Reason
		f.judge(ikereport.PartIKEv1, ikereport.IKEv1Item, verdict)
		f.note("IKE version", "IKEv1 ("+report.IKEv1+")", verdict)
	}

	for _, list := range []struct {
		use        string
		category   string
		part       string
		algorithms []ikereport.AlgorithmReport
	}{
		{keyExchangeUse(len(report.PostQuantumKeyExchange) > 0), "Key exchange", ikereport.PartKeyExchange, report.KeyExchange},
		{UseKeyExchange, "Post-quantum key exchange", ikereport.PartPostQuantumKeyExchange, report.PostQuantumKeyExchange},
		{"", "Encryption", ikereport.PartEncryption, report.Encryption},
		{"", "PRF", ikereport.PartPRF, report.PRF},
		{"", "Integrity", ikereport.PartIntegrity, report.Integrity},
		{UseEndEntity, "Signature hash", ikereport.PartSignatureHash, report.SignatureHashes},
	} {
		for i := range list.algorithms {
			a := &list.algorithms[i]
			verdict := p.ClassifyAs(ProtocolIKE, list.use, a.Name, a.Primitives)
			a.Classification, a.Reason = verdict.Classification, verdict.Reason
			f.judge(list.part, a.Name, verdict)
			f.note(list.category, a.Name, verdict)
		}
	}

	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ---------------------------------------------------------------------------
// VNC
// ---------------------------------------------------------------------------

// ApplyVNC classifies a VNC server's security types. The key size, where the
// server revealed it, is added to the type's building blocks. A type with no
// building blocks (VeNCrypt with a certificate) is judged by the TLS scan.
func (p *Policy) ApplyVNC(report *vncreport.Report) *judgement.Report {
	f := &findings{judged: &judgement.Report{}}
	for i := range report.SecurityTypes {
		t := &report.SecurityTypes[i]
		if t.KeyBits > 0 {
			size := certinfo.KeyPrimitives("RSA", t.KeyBits, "")
			if t.Name == "Apple Diffie-Hellman" {
				size = []string{tlsreport.FFDHPrimitive(t.KeyBits)}
			}
			t.Primitives = append(append([]string{}, t.Primitives...), size...)
		}
		if len(t.Primitives) == 0 {
			continue
		}
		verdict := p.ClassifyAs(ProtocolVNC, UseEndEntity, t.Name, t.Primitives)
		t.Classification, t.Reason = verdict.Classification, verdict.Reason
		f.judge(vncreport.PartSecurityType, t.Name, verdict)
		f.note("Security type", t.Name, verdict)
	}
	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ---------------------------------------------------------------------------
// Oracle Net
// ---------------------------------------------------------------------------

// OracleAlgorithmName is the name the Oracle Net result is classified
// under, and the name to use for it in a policy file's "algorithms" part.
const OracleAlgorithmName = "Oracle Net without TLS"

// ApplyOracle classifies an Oracle Net report. There is only one thing to
// classify, and only if a listener was found: the port's encryption,
// which is Native Network Encryption or none.
func (p *Policy) ApplyOracle(report *oraclereport.Report) *judgement.Report {
	f := &findings{judged: &judgement.Report{}}
	if report.ListenerDetected {
		verdict := p.Classify(ProtocolOracle, OracleAlgorithmName, report.Primitives)
		report.Classification, report.Reason = verdict.Classification, verdict.Reason
		f.judge(oraclereport.PartOracleNet, oraclereport.ItemOracleNet, verdict)
		f.note("Encryption", OracleAlgorithmName, verdict)
	}
	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ---------------------------------------------------------------------------
// PPTP
// ---------------------------------------------------------------------------

// PPTPAlgorithmName is the name the PPTP result is classified under, and
// the name to use for it in a policy file's "algorithms" part.
const PPTPAlgorithmName = "PPTP"

// ApplyPPTP classifies a PPTP report. There is only one thing to
// classify, and only if a server was found: PPTP itself.
func (p *Policy) ApplyPPTP(report *pptpreport.Report) *judgement.Report {
	f := &findings{judged: &judgement.Report{}}
	if report.ServerDetected {
		verdict := p.Classify(ProtocolPPTP, PPTPAlgorithmName, report.Primitives)
		report.Classification, report.Reason = verdict.Classification, verdict.Reason
		f.judge(pptpreport.PartPPTP, pptpreport.ItemPPTP, verdict)
		f.note("VPN protocol", PPTPAlgorithmName, verdict)
	}
	report.Compliant = orEmpty(f.compliantLines())
	report.NonCompliant = orEmpty(f.nonCompliantLines())
	report.Notes = f.addNotes(report.Notes)
	report.NotCoveredByPolicy = orEmpty(f.notCovered)
	return f.finish()
}

// ---------------------------------------------------------------------------
// Helpers for the above
// ---------------------------------------------------------------------------

// orEmpty turns a nil list into an empty one, so the JSON shows [] rather
// than null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// Primitives used by key and certificate checks, for the coverage test.
func keyAndCertificatePrimitives() []string {
	all := []string{}
	for _, bits := range []int{512, 1024, 2048, 3072, 4096} {
		all = append(all, certinfo.KeyPrimitives("RSA", bits, "")...)
	}
	for _, curve := range []string{"P-224", "P-256", "P-384", "P-521"} {
		all = append(all, certinfo.KeyPrimitives("ECDSA", 0, curve)...)
	}
	all = append(all, certinfo.KeyPrimitives("Ed25519", 0, "")...)
	all = append(all, certinfo.KeyPrimitives("DSA", 0, "")...)
	for _, name := range []string{"Ed448", "X25519", "X448", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		all = append(all, certinfo.KeyPrimitives(name, 0, "")...)
	}
	for _, name := range certinfo.SLHDSAByOID {
		all = append(all, certinfo.KeyPrimitives(name, 0, "")...)
		all = append(all, certinfo.CertificateSignaturePrimitives(name)...)
	}
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		all = append(all, certinfo.KeyPrimitives(name, 0, "")...)
		all = append(all, certinfo.CertificateSignaturePrimitives(name)...)
	}
	for _, name := range []string{"MD2-RSA", "MD5-RSA", "SHA1-RSA", "SHA256-RSA", "SHA384-RSA", "SHA512-RSA",
		"DSA-SHA1", "DSA-SHA256", "ECDSA-SHA1", "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512",
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS", "Ed25519"} {
		all = append(all, certinfo.CertificateSignaturePrimitives(name)...)
	}
	return all
}

// certificateName names a certificate in a finding. Many certificates now
// have an empty subject (Let's Encrypt has stopped filling it in), so the
// first host name, or else the start of the fingerprint, is used instead.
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

// keyExchangeUse gives the use for the classical key exchange of an IKE
// proposal or server. If an additional, post-quantum exchange goes with it
// (RFC 9370) the two together are a hybrid, so the classical one is judged as
// the classical half of a hybrid (see UseHybridClassical).
func keyExchangeUse(hasPostQuantum bool) string {
	if hasPostQuantum {
		return UseHybridClassical
	}
	return UseKeyExchange
}

// hasPostQuantum reports whether any of the proposal's additional key
// exchange rounds uses a post-quantum KEM.
func hasPostQuantum(rounds []ikereport.AdditionalKeyExchange) bool {
	for _, round := range rounds {
		for _, algorithm := range round.Algorithms {
			for _, primitive := range algorithm.Primitives {
				if pqc.IsKEM(primitive) {
					return true
				}
			}
		}
	}
	return false
}

// JudgeServer judges every protocol report in a server's report, and
// returns the verdicts. A redirect or QUIC scan inside it is a report of
// its own, judged on its own.
func (p *Policy) JudgeServer(report *netreport.Server) *netreport.ServerVerdicts {
	verdicts := &netreport.ServerVerdicts{Policy: p.Info()}
	if report.TLS != nil {
		verdicts.TLS = p.ApplyTLS(report.TLS)
	}
	if report.TLSStrict != nil {
		verdicts.TLSStrict = p.ApplyTLS(report.TLSStrict)
	}
	if report.VNC != nil {
		verdicts.VNC = p.ApplyVNC(report.VNC)
	}
	if report.SSH != nil {
		verdicts.SSH = p.ApplySSH(report.SSH)
	}
	if report.IKE != nil {
		verdicts.IKE = p.ApplyIKE(report.IKE)
	}
	if report.Oracle != nil {
		verdicts.Oracle = p.ApplyOracle(report.Oracle)
	}
	if report.PPTP != nil {
		verdicts.PPTP = p.ApplyPPTP(report.PPTP)
	}
	return verdicts
}

// JudgeClient judges every protocol report in a client's report, and
// returns the verdicts.
func (p *Policy) JudgeClient(report *netreport.Client) *netreport.ClientVerdicts {
	verdicts := &netreport.ClientVerdicts{Policy: p.Info()}
	if report.TLS != nil {
		verdicts.TLS = p.ApplyTLSClient(report.TLS)
	}
	if report.SSH != nil {
		verdicts.SSH = p.ApplySSHClient(report.SSH)
	}
	if report.IKE != nil {
		verdicts.IKE = p.ApplyIKEClient(report.IKE)
	}
	return verdicts
}
