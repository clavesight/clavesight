package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
)

// # WHAT A POLICY FILE CAN SAY ABOUT READINESS
//
// Whether something is ready for post-quantum cryptography is decided by
// Clavesight's own standard (package catalogue). A policy file can make that
// standard stricter: it names algorithms not to trust, and they stop counting
// at once, in every readiness answer, summary and verdict, without waiting for
// a new release of Clavesight. It works on saved results too.
//
// It also says whether a classical certificate, or host key, holds back the
// overall answer. The standard policy allows one, as post-quantum certificates
// are not yet widely available, and the strict policy does not. The key
// exchange has no such setting: classical key exchange is never ready.
//
// It cannot count an algorithm that Clavesight does not, so that a report with
// good answers means
// the same whoever made it, or better. This file is the only place that says
// so: judgement.Trust, which the answers ask, would take additions as easily
// (see the comment there). A file that tried it would need a section of its
// own beside do_not_trust, which today is an unknown field and an error.

// Readiness is the "readiness" section of a policy file.
type Readiness struct {
	// ClassicalCertificates says whether something whose key exchange is
	// post-quantum is ready with a classical certificate or host key:
	// CertificatesAllowed or CertificatesRefused. A file that extends a
	// built-in policy and leaves it out has that policy's; any other file
	// that leaves it out refuses them.
	ClassicalCertificates string `json:"classical_certificates,omitempty"`

	// DoNotTrust names post-quantum algorithms that are not to count, each
	// with the reason, which the reports give: a family ("lattice"), an
	// algorithm ("ML-KEM") or one size of it ("ML-KEM-768").
	DoNotTrust map[string]string `json:"do_not_trust"`
}

// The values of ClassicalCertificates.
const (
	CertificatesAllowed = "allowed"
	CertificatesRefused = "refused"
)

// allowsClassicalCertificates is ClassicalCertificates as a yes or no.
func (r Readiness) allowsClassicalCertificates() bool {
	return r.ClassicalCertificates == CertificatesAllowed
}

// checkClassicalCertificates checks the setting's value.
func (p *Policy) checkClassicalCertificates() error {
	switch value := p.Readiness.ClassicalCertificates; value {
	case "", CertificatesAllowed, CertificatesRefused:
		return nil
	default:
		return fmt.Errorf(`"readiness", "classical_certificates" is %q: it can be %q or %q`, value, CertificatesAllowed, CertificatesRefused)
	}
}

// settleReadiness checks the "readiness" section, puts its names in
// Clavesight's own spelling, and makes the policy's Trust from it. A mistake is
// an error, not a warning: someone who writes this section is relying on it,
// and a name that matched nothing would leave the answers too good.
func (p *Policy) settleReadiness() error {
	known := map[string]string{} // loose spelling -> the proper name
	for _, name := range catalogue.GroupNames() {
		known[looseName(name)] = name
	}
	for _, name := range Default(p.subjects).PrimitiveNames() { // the sizes
		if catalogue.IsPostQuantum(name) {
			known[looseName(name)] = name
		}
	}

	settled, entries := map[string]string{}, []policyinfo.Untrusted{}
	wrote := map[string]string{} // proper name -> the spelling in the file
	names := make([]string, 0, len(p.Readiness.DoNotTrust))
	for name := range p.Readiness.DoNotTrust {
		names = append(names, name)
	}
	slices.Sort(names) // the same error every time
	for _, name := range names {
		const section = `"readiness", "do_not_trust"`
		proper, found := known[looseName(name)]
		if !found {
			if catalogue.NamesKEM(name) {
				return fmt.Errorf("%s names %q, which is a key exchange made of more than one algorithm: name the post-quantum one alone, such as %q", section, name, "ML-KEM")
			}
			return fmt.Errorf("%s names %q, which is not a post-quantum algorithm Clavesight knows. Use a family (%s), an algorithm (%s) or one size of it, such as %q",
				section, name, strings.Join(catalogue.Families(), ", "), strings.Join(catalogue.Algorithms(), ", "), "ML-KEM-768")
		}
		if other, clash := wrote[proper]; clash {
			return fmt.Errorf("%s names %q and %q, which are the same (%s): keep one", section, other, name, proper)
		}
		reason := strings.TrimSpace(p.Readiness.DoNotTrust[name])
		if reason == "" {
			return fmt.Errorf("%s needs a reason for %q, which the reports will give", section, name)
		}
		wrote[proper], settled[proper] = name, reason
		entries = append(entries, policyinfo.Untrusted{Name: proper, Reason: reason})
	}
	p.Readiness.DoNotTrust = settled
	p.trust = judgement.NewTrust(entries).WithCertificates(p.Readiness.allowsClassicalCertificates())
	return nil
}

// Trust says which algorithms count as post-quantum under this policy, for
// package judge to give to the reports.
func (p *Policy) Trust() judgement.Trust { return p.trust }
