package servicesettings

// Judging the lists of cipher suites. A list is for TLS 1.2 and older: the suites of TLS
// 1.3 have a setting of their own, and none of them is weak.
//
// Every suite here has classical key exchange, which no list can change: that TLS 1.2 is
// allowed at all is judged with the versions. So the policy is asked about each suite as
// the fallback it is beside TLS 1.3, and what it still fails is what a better list would
// put right: no forward secrecy, SHA-1, RC4.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// partCipher names the verdicts on the suites in the report's verdicts.
const partCipher = "service_setting_cipher"

// listIn gives the function that a program with cipher lists has in service.ciphers: the
// value of a setting with one of these names.
func listIn(names ...string) func(servicereport.Setting) string {
	return func(s servicereport.Setting) string {
		if slices.Contains(names, s.Name) {
			return s.Value
		}
		return ""
	}
}

// commandCiphers is the list in an OpenSSL command that a directive hands on
// ("CipherString HIGH").
func commandCiphers(text string) string {
	if command, list, _ := strings.Cut(text, " "); strings.EqualFold(command, "cipherstring") {
		return list
	}
	return ""
}

// suiteNumber gives a suite's number by its IANA name, which some programs write with
// "-" (OpenVPN).
func suiteNumber(name string) (uint16, bool) {
	_, id, _, found := tlsreport.CipherSuiteByName(strings.ReplaceAll(name, "-", "_"))
	return id, found
}

// weakness is one reason for which the policy fails suites of a list.
type weakness struct {
	reason judgement.Reason
	suites []string // OpenSSL's names
	old    bool     // all of them are suites that many builds of OpenSSL leave out
}

// weaknesses asks the policy about the suites that a list allows, and groups those it
// fails by the reason. A suite with two reasons is under both, as each needs a change of
// its own. f is told the verdict on each.
//
// Left out are the suites that need more than the list to be used: a shared secret or a
// DSA certificate. An old one (RC4) counts only if the list means it, as "ALL" reaches
// it only in the few builds of OpenSSL that still have it. Old suites are grouped apart.
func weaknesses(list string, c subject.Classifier, f subject.HostFindings) []weakness {
	found := []weakness{}
	allowed, _ := opensslrules.CiphersAllowed(list, suiteNumber)
	for _, suite := range allowed {
		info, known := tlsreport.FindLegacyCipherSuite(suite.ID)
		if !known || suite.NeedsSharedSecret() || suite.NeedsDSA() || suite.Old() && !suite.Named {
			continue
		}
		verdict := subject.IsFallback.Classify(c, subject.ProtocolTLS, "", info.Name, listPrimitives(info))
		f.Judge(partCipher, info.Name, verdict)
		if verdict.Classification != judgement.NonCompliant {
			continue
		}
		for _, reason := range reasonsFor(suite, verdict) {
			i := slices.IndexFunc(found, func(w weakness) bool { return w.old == suite.Old() && w.reason.String() == reason.String() })
			if i < 0 {
				i = len(found)
				found = append(found, weakness{reason: reason, old: suite.Old()})
			}
			found[i].suites = append(found[i].suites, suite.Name)
		}
	}
	// What is certain comes first.
	slices.SortStableFunc(found, func(a, b weakness) int {
		switch {
		case a.old == b.old:
			return 0
		case a.old:
			return 1
		}
		return -1
	})
	return found
}

// listPrimitives are the primitives a suite is judged by here: all but the key that signs,
// which is judged with the certificate, or that of RSA key transport, of which
// "RSA-key-transport" says what a list can put right.
func listPrimitives(suite tlsreport.CipherSuiteInfo) []string {
	return slices.DeleteFunc(tlsreport.CipherSuitePrimitives(suite), func(p string) bool { return p == "RSA" || p == "ECDSA" })
}

// reasonsFor are the reasons that count for a suite. For an old one that is its encryption
// alone, if the policy fails that: taking "RC4" out of the list puts all of it right.
func reasonsFor(suite opensslrules.Allowed, verdict judgement.Verdict) []judgement.Reason {
	if suite.Old() {
		for _, reason := range verdict.Reasons {
			if slices.Contains(reason.Primitives, suite.Encryption()) {
				return []judgement.Reason{reason}
			}
		}
	}
	return verdict.Reasons
}

// String says what a list allows: "19 cipher suites, such as AES128-SHA".
func (w weakness) String() string {
	text := "cipher suite " + w.suites[0]
	if len(w.suites) > 1 {
		text = fmt.Sprintf("%d cipher suites, such as %s", len(w.suites), w.suites[0])
	}
	if w.old {
		text += ", if its TLS library still has it"
	}
	return "allows " + text
}

// judgeCiphers judges a setting that is a list of cipher suites. all is every setting of
// the report.
func judgeCiphers(s servicereport.Setting, all []servicereport.Setting, c subject.Classifier, f subject.HostFindings) {
	of := serviceOf(s)
	if of == nil || of.ciphers == nil || of.ciphers(s) == "" || onlyTLS13(s, all) {
		return
	}
	for _, w := range weaknesses(of.ciphers(s), c, f) {
		if counts(s) {
			f.NoteAbout(findingTitle(s), w.String(), judgement.Verdict{Classification: judgement.NonCompliant, Reasons: []judgement.Reason{w.reason}})
		}
	}
}

// onlyTLS13 says whether a cipher list goes unused because the settings beside it allow
// TLS 1.3 alone. It is said only where they surely apply to the same connections: on the
// same line, or on the same known ports (but not in Caddy, whose sites each have their
// own versions).
func onlyTLS13(list servicereport.Setting, all []servicereport.Setting) bool {
	only := false
	for _, s := range all {
		if s.Service != list.Service || s.Container != list.Container || s.File != list.File || !counts(s) {
			continue
		}
		sameLine := s.Line == list.Line && s.Line > 0
		samePorts := list.Service != servicereport.Caddy && len(list.Ports) > 0 && !slices.ContainsFunc(list.Ports, func(port int) bool { return !slices.Contains(s.Ports, port) })
		if !sameLine && !samePorts {
			continue
		}
		versions := VersionsNamed(s)
		if len(versions) == 0 {
			continue
		}
		if slices.ContainsFunc(versions, func(v string) bool { return v != "TLS 1.3" }) {
			return false
		}
		only = true
	}
	return only
}
