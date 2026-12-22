package judgement

import (
	"cmp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
)

// # WHICH ALGORITHMS COUNT AS POST-QUANTUM
//
// Clavesight has a standard of its own for what is ready for post-quantum
// cryptography: the algorithms of package catalogue. A policy file can make
// that standard stricter, by naming algorithms that it does not trust. Trust
// is the two together, and the only place that decides: every readiness
// answer and summary asks it whether an algorithm counts, and none asks the
// catalogue.
//
// A report carries the Trust it is judged with (netreport.Server.Trust and
// the others), which package judge sets before anything is worked out.
//
// Stricter only is a rule about what a policy file may say (package policy),
// not about this type. To let a file also add an algorithm, give Trust a list
// of the added ones, and have counts look there too: nothing that asks
// Trust needs to change.

// Trust says which algorithms count as post-quantum. The zero value is
// Clavesight's own standard, with nothing taken away, and classical
// certificates allowed, as in the standard policy.
type Trust struct {
	// not holds what is not trusted, the narrowest names first, so that the
	// reason given for "ML-KEM-768" wins over the one for "lattice".
	not []policyinfo.Untrusted
	// refusesClassical is set if a classical certificate or host key holds
	// back the overall answer (AllowsClassicalCertificates).
	refusesClassical bool
}

// WithCertificates is t, with whether the policy allows a classical
// certificate or host key.
func (t Trust) WithCertificates(allowed bool) Trust {
	t.refusesClassical = !allowed
	return t
}

// AllowsClassicalCertificates says whether something whose key exchange is
// post-quantum is ready although its certificate or host key is classical. The
// policy decides (its "classical_certificates" setting).
func (t Trust) AllowsClassicalCertificates() bool { return !t.refusesClassical }

// NewTrust is Clavesight's own standard without the algorithms named.
func NewTrust(doNotTrust []policyinfo.Untrusted) Trust {
	not := slices.Clone(doNotTrust)
	slices.SortFunc(not, func(a, b policyinfo.Untrusted) int {
		return cmp.Or(catalogue.Breadth(a.Name)-catalogue.Breadth(b.Name), strings.Compare(a.Name, b.Name))
	})
	return Trust{not: not}
}

// DoNotTrust lists what is not trusted; empty for Clavesight's own standard.
func (t Trust) DoNotTrust() []policyinfo.Untrusted {
	return append([]policyinfo.Untrusted{}, t.not...)
}

// Stricter says whether anything is not trusted that Clavesight's own
// standard would count.
func (t Trust) Stricter() bool { return len(t.not) > 0 }

// refusal gives the entry that says not to trust a primitive.
func (t Trust) refusal(primitive string) (policyinfo.Untrusted, bool) {
	for _, entry := range t.not {
		if catalogue.Covers(entry.Name, primitive) {
			return entry, true
		}
	}
	return policyinfo.Untrusted{}, false
}

// counts says whether a primitive is one that Clavesight's own standard
// counts (standard is its question) and that is trusted.
func (t Trust) counts(primitive string, standard func(string) bool) bool {
	_, refused := t.refusal(primitive)
	return standard(primitive) && !refused
}

// HasKEM says whether any of an algorithm's primitives is a post-quantum key
// exchange that counts.
func (t Trust) HasKEM(primitives []string) bool {
	return slices.ContainsFunc(primitives, func(p string) bool { return t.counts(p, catalogue.IsKEM) })
}

// HasSignature says whether any of an algorithm's primitives is a
// post-quantum signature that counts.
func (t Trust) HasSignature(primitives []string) bool {
	return slices.ContainsFunc(primitives, func(p string) bool { return t.counts(p, catalogue.IsSignature) })
}

// Refusal gives the entry that stops an algorithm from counting: it has
// post-quantum primitives, and none of them is trusted. Refused is false for
// an algorithm that counts, and for one that is not post-quantum at all.
func (t Trust) Refusal(primitives []string) (entry policyinfo.Untrusted, refused bool) {
	for _, primitive := range primitives {
		if !catalogue.IsPostQuantum(primitive) {
			continue
		}
		found, not := t.refusal(primitive)
		if !not {
			return policyinfo.Untrusted{}, false // one that is trusted is enough
		}
		if !refused {
			entry, refused = found, true
		}
	}
	return entry, refused
}

// NotTrusted words why an algorithm (or several, by name) does not count:
// "X25519MLKEM768 is not trusted by the policy file". It says "the policy
// file" because a machine can have a crypto policy too. The reason that the
// file gives is not repeated here: one report can have dozens of these
// lines, and its "Not trusted" row and its verdicts give the reason.
func NotTrusted(names []string) string {
	verb := " is "
	if len(names) > 1 {
		verb = " are "
	}
	return strings.Join(names, ", ") + verb + NotTrustedReason
}

// NotTrustedReason is how the reason of a verdict on an algorithm that is not
// trusted starts.
const NotTrustedReason = "not trusted by the policy file"
