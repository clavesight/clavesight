package policy

// This file judges the network reports: a verdict on every algorithm,
// certificate and key found, and the "non-compliant" and "not covered by
// policy" summary lists (host reports are judged in host.go).
//
// The scanners themselves only report facts (including each algorithm's
// primitives). All judgement happens here, and it is returned as verdicts:
// the report itself is not changed (see package judgement).

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/subject"
)

// findings collects the summary lists while a report is being classified.
type findings struct {
	// judged is the judgement being made: each verdict, by part and item.
	judged *judgement.Report

	compliant    []finding
	notPreferred []finding
	nonCompliant []finding
	notCovered   []string
	notJudged    []finding
	trust        judgement.Trust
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
// sshreport.BestFirst). A name listed twice keeps its first place.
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
	reason   string // the reason in full
	group    string // the reason as a group shares it (see groupReason)
	rank     int    // its place in the scanner's best-first list (see rankOf)

	quantumOnly bool // it fails only because of a future quantum computer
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

// FallbackReason is the reason the built-in policy gives for classical key
// exchange that is only a fallback (UseClassicalFallback), and the reason
// given for a group of findings with it. A test checks that the two agree.
const FallbackReason = "fallback for clients without post-quantum"

// QuantumNote explains QuantumReason, in the notes of a report that has it.
// QuantumMeaning is the part of it that never changes (see quantumNote).
const (
	QuantumMeaning = "quantum-vulnerable: broken by a quantum computer (Shor's algorithm)."
	QuantumNote    = QuantumMeaning + " Replace key exchange with ML-KEM, and signatures and certificates with ML-DSA or SLH-DSA."
)

// quantumNote is QuantumNote, whose advice names only algorithms that the
// policy trusts.
func quantumNote(trust judgement.Trust) string {
	if !trust.Stricter() {
		return QuantumNote
	}
	advice := []string{}
	if trust.HasKEM(catalogue.TLSDefault) {
		advice = append(advice, "key exchange with "+catalogue.MLKEM)
	}
	signatures := []string{}
	for _, name := range []string{catalogue.MLDSA, catalogue.SLHDSA} {
		if !slices.ContainsFunc(trust.DoNotTrust(), func(entry policyinfo.Untrusted) bool { return catalogue.Covers(entry.Name, name) }) {
			signatures = append(signatures, name)
		}
	}
	if len(signatures) > 0 {
		advice = append(advice, "signatures and certificates with "+strings.Join(signatures, " or "))
	}
	if len(advice) == 0 {
		return QuantumMeaning
	}
	return QuantumMeaning + " Replace " + strings.Join(advice, ", and ") + "."
}

// note records a verdict in the summary lists if it needs attention.
// category says what kind of thing it is, for example "Cipher suite".
func (f *findings) note(category string, name string, verdict Verdict) {
	line := category + ": " + name
	if reason := verdict.Reason(); reason != "" {
		line += " (" + reason + ")"
	}
	f.quantum = f.quantum || saysQuantum(verdict)
	f.noteKind(category)
	item := finding{category, name, line, verdict.Reason(), groupReason(verdict), f.rankOf(name), futureOnly(verdict)}
	switch verdict.Classification {
	case Compliant:
		f.compliant = addFinding(f.compliant, item)
	case NotPreferred:
		f.notPreferred = addFinding(f.notPreferred, item)
	case NonCompliant:
		f.nonCompliant = addFinding(f.nonCompliant, item)
	case NotCovered:
		f.notCovered = appendOnce(f.notCovered, line)
	case NotJudged:
		f.notJudged = addFinding(f.notJudged, item)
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

// compliantLines makes the summary of the good findings: those the
// policy prefers first, then the others, grouped as nonCompliantLines groups
// its findings. Each line says which of the two it is, with the reason if
// the policy gives one: "Key exchange: mlkem768x25519-sha256 (compliant)",
// "2 key exchanges: sntrup761x25519-sha512, ... (compliant-not-preferred;
// sntrup761: post-quantum, but not NIST-standardised)". The readable reports
// write the second verdict as "compliant" too (output's findingBullet).
func (f *findings) compliantLines() []string {
	lines := []string{}
	for _, list := range []struct {
		word     string
		findings []finding
	}{{Compliant, f.compliant}, {NotPreferred, f.notPreferred}} {
		// The verdict goes in front of the reason, so that the line reads
		// alike alone or in a group.
		labelled := []finding{}
		for _, item := range list.findings {
			reason, group := list.word, list.word
			if item.reason != "" {
				reason, group = reason+"; "+item.reason, group+"; "+item.group
			}
			labelled = append(labelled, finding{item.category, item.name, item.category + ": " + item.name + " (" + reason + ")", reason, group, item.rank, item.quantumOnly})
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
//
// What is weak today (RC4, SHA-1, RSA-1024) comes before what fails only
// because of a future quantum computer, which is most of a long list.
func (f *findings) nonCompliantLines() []string {
	weak, quantum := []finding{}, []finding{}
	for _, item := range f.nonCompliant {
		if item.quantumOnly {
			quantum = append(quantum, item)
		} else {
			weak = append(weak, item)
		}
	}
	return append(groupedLines(f.bestFirst(weak)), groupedLines(f.bestFirst(quantum))...)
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
			if other.category == first.category && other.group == first.group {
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
			if first.group != "" {
				line += " (" + first.group + ")"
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
func groupReason(verdict Verdict) string {
	parts := []string{}
	for _, reason := range verdict.Reasons {
		if reason.Text == QuantumReason || reason.Text == FallbackReason ||
			reason.Text == judgement.ClassicalCertificateReason || strings.HasPrefix(reason.Text, judgement.NotTrustedReason) {
			parts = append(parts, reason.Text) // true of every member, whatever its primitives
		} else {
			parts = append(parts, reason.String())
		}
	}
	return strings.Join(parts, "; ")
}

// futureOnly says whether everything wrong with something is that a quantum
// computer will break it: it is sound today.
func futureOnly(verdict Verdict) bool {
	future := []string{QuantumReason, NoPostQuantumReason, judgement.RootKeyReason, judgement.PublisherKeyReason}
	return len(verdict.Reasons) > 0 && !slices.ContainsFunc(verdict.Reasons, func(reason judgement.Reason) bool {
		return !slices.Contains(future, reason.Text)
	})
}

// saysQuantum says whether any of a verdict's reasons uses the words that
// QuantumNote explains. It looks inside the text because a policy file may
// use them in a longer reason of its own.
func saysQuantum(verdict Verdict) bool {
	return slices.ContainsFunc(verdict.Reasons, func(reason judgement.Reason) bool {
		return strings.Contains(reason.Text, QuantumReason)
	})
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
	f.judged.NotJudged = orEmpty(groupedLines(f.bestFirst(f.notJudged)))
	if f.quantum {
		f.judged.Notes = []string{quantumNote(f.trust)}
	}
	return f.judged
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
// Clients (listening mode)
// ---------------------------------------------------------------------------
//
// In listening mode (clavesight listen) the reports describe what a client
// offered. They use the same primitives and the same "tls" and "ssh"
// algorithm names as the server reports, so one policy covers both.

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
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS", "Ed25519", "Ed448"} {
		all = append(all, certinfo.CertificateSignaturePrimitives(name)...)
	}
	return all
}

// JudgeServer judges every protocol report in a server's report, and
// returns the verdicts. A redirect or QUIC scan inside it is a report of
// its own, judged on its own.
func (p *Policy) JudgeServer(report *netreport.Server) *judgement.Verdicts {
	verdicts := &judgement.Verdicts{Policy: p.Info()}
	// The protocols that are subjects judge themselves.
	for _, s := range p.subjects.Servers {
		if c, ok := s.(subject.Conditional); ok && !c.Judges(report) {
			continue
		}
		if s.Present(report) {
			f := &findings{judged: &judgement.Report{}}
			if ranked, ok := s.(subject.Ranked); ok {
				f = rankedFindings(ranked.BestFirst())
			}
			f.trust = p.trust
			s.Judge(report, p, subjectFindings{f})
			if verdicts.Subjects == nil {
				verdicts.Subjects = map[string]*judgement.Report{}
			}
			verdicts.Subjects[s.Name()] = f.finish()
		}
	}
	return verdicts
}

// JudgeClient judges every protocol report in a client's report, and
// returns the verdicts.
func (p *Policy) JudgeClient(report *netreport.Client) *judgement.Verdicts {
	verdicts := &judgement.Verdicts{Policy: p.Info()}
	// The protocols that are subjects judge themselves.
	for _, s := range p.subjects.Clients {
		if s.Present(report) {
			f := &findings{judged: &judgement.Report{}}
			if ranked, ok := s.(subject.Ranked); ok {
				f = rankedFindings(ranked.BestFirst())
			}
			f.trust = p.trust
			s.Judge(report, p, subjectFindings{f})
			if verdicts.Subjects == nil {
				verdicts.Subjects = map[string]*judgement.Report{}
			}
			verdicts.Subjects[s.Name()] = f.finish()
		}
	}
	return verdicts
}
