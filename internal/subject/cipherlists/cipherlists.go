// Package cipherlists judges the lists of cipher suites in settings, for the subjects that
// have some: services, openssl.cnf and GnuTLS's settings. A list is for TLS 1.2 and older:
// the suites of TLS 1.3 have a setting of their own, and none of them is weak.
//
// Every suite here has classical key exchange, which no list can change: that TLS 1.2 is
// allowed at all is judged with the versions. The policy is therefore asked about each suite
// as the fallback it is beside TLS 1.3, and what it still fails is what a better list would
// put right: no forward secrecy, SHA-1, RC4.
package cipherlists

import (
	"fmt"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/gnutlsrules"
	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Suite is a cipher suite that a list allows.
type Suite struct {
	id   uint16
	name string // as the list's own library names it, or a standard name

	// old is the encryption of an old suite, as the policy names it ("RC4"): it counts
	// first among the reasons. "" for any other.
	old string

	// mayBeGone says that many builds of the library leave the suite out.
	mayBeGone bool
}

// Suites gives the suites that a cipher list allows, of OpenSSL's form or of GnuTLS's.
//
// Left out are the suites that need more than the list to be used: a shared secret or a
// DSA certificate. An old one (RC4) counts only if the list means it, as "ALL" reaches
// it only in the few builds of OpenSSL that still have it.
func Suites(list string) []Suite {
	if gnutlsrules.IsPriority(list) {
		return OfGnuTLS(gnutlsrules.CiphersAllowed(list))
	}
	found := []Suite{}
	allowed, _ := opensslrules.CiphersAllowed(list, suiteNumber)
	for _, suite := range allowed {
		if suite.NeedsSharedSecret() || suite.NeedsDSA() || suite.Old() && !suite.Named {
			continue
		}
		one := Suite{id: suite.ID, name: suite.Name, mayBeGone: suite.Old()}
		if suite.Old() {
			one.old = suite.Encryption()
		}
		found = append(found, one)
	}
	return found
}

// NeedGroup says whether every suite that a list allows takes its key exchange from the
// list of groups (ECDHE). It is false for a list that is not understood, or allows none.
func NeedGroup(list string) bool {
	allowed, known := opensslrules.CiphersAllowed(list, suiteNumber)
	some := false
	for _, suite := range allowed {
		if suite.NeedsSharedSecret() {
			continue
		}
		if !suite.NeedsGroup() {
			return false
		}
		some = true
	}
	return known && some && !gnutlsrules.IsPriority(list)
}

// OfGnuTLS gives GnuTLS's suites, which have its old ones in every build. They have their
// standard names, as GnuTLS's own are hardly seen elsewhere.
func OfGnuTLS(allowed []gnutlsrules.Suite) []Suite {
	found := []Suite{}
	for _, suite := range allowed {
		info, _ := tlsreport.FindLegacyCipherSuite(suite.ID)
		found = append(found, Suite{id: suite.ID, name: info.Name, old: map[string]string{"ARCFOUR-128": "RC4", "3DES-CBC": "3DES"}[suite.Cipher]})
	}
	return found
}

// suiteNumber gives a suite's number by its IANA name, which some programs write with
// "-" (OpenVPN).
func suiteNumber(name string) (uint16, bool) {
	_, id, _, found := tlsreport.CipherSuiteByName(strings.ReplaceAll(name, "-", "_"))
	return id, found
}

// Judge asks the policy about the suites that a setting allows, and adds a finding about it
// for each reason to fail some. part names the verdicts on the suites in the report's
// verdicts, and title the setting in the findings: "" for one that does not count.
func Judge(suites []Suite, part, title string, c subject.Classifier, f subject.HostFindings) {
	for _, w := range weaknesses(suites, part, c, f) {
		if title != "" {
			f.NoteAbout(title, w.String(), judgement.Verdict{Classification: judgement.NonCompliant, Reasons: []judgement.Reason{w.reason}})
		}
	}
}

// weakness is one reason for which the policy fails suites of a list.
type weakness struct {
	reason    judgement.Reason
	suites    []string
	mayBeGone bool // all of them are suites that many builds of the library leave out
}

// weaknesses groups the suites that the policy fails by the reason. A suite with two reasons
// is under both, as each needs a change of its own. Those that may be gone are grouped apart.
// f is told the verdict on each suite.
func weaknesses(suites []Suite, part string, c subject.Classifier, f subject.HostFindings) []weakness {
	found := []weakness{}
	for _, suite := range suites {
		info, known := tlsreport.FindLegacyCipherSuite(suite.id)
		if !known {
			continue
		}
		verdict := subject.IsFallback.Classify(c, subject.ProtocolTLS, "", info.Name, listPrimitives(info))
		f.Judge(part, info.Name, verdict)
		if verdict.Classification != judgement.NonCompliant {
			continue
		}
		for _, reason := range reasonsFor(suite, verdict) {
			i := slices.IndexFunc(found, func(w weakness) bool {
				return w.mayBeGone == suite.mayBeGone && w.reason.String() == reason.String()
			})
			if i < 0 {
				i = len(found)
				found = append(found, weakness{reason: reason, mayBeGone: suite.mayBeGone})
			}
			found[i].suites = append(found[i].suites, suite.name)
		}
	}
	// What is certain comes first.
	slices.SortStableFunc(found, func(a, b weakness) int {
		switch {
		case a.mayBeGone == b.mayBeGone:
			return 0
		case a.mayBeGone:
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
func reasonsFor(suite Suite, verdict judgement.Verdict) []judgement.Reason {
	for _, reason := range verdict.Reasons {
		if suite.old != "" && slices.Contains(reason.Primitives, suite.old) {
			return []judgement.Reason{reason}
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
	if w.mayBeGone {
		text += ", if its TLS library still has it"
	}
	return "allows " + text
}
