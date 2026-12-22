package subject

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// Tally sorts the algorithms that one end offers into those that count as
// post-quantum and the rest, for the summary lines and the readiness answer.
// Every subject counts with it, so that they all apply the policy's Trust,
// and word it, the same way. Make one with CountKeyExchanges or
// CountSignatures, and Add each algorithm.
type Tally struct {
	// Names are the algorithms that count, in the order offered.
	Names []string
	// Classical says that something else is offered too, which includes the
	// algorithms that are not trusted.
	Classical bool

	refused  []refused // the ones that would count but are not trusted
	older    bool      // something that is not post-quantum at all is offered
	trust    judgement.Trust
	counts   func([]string) bool // whether an algorithm of these primitives counts
	standard func([]string) bool // whether it would, if everything were trusted
}

// refused is the algorithms not trusted for one reason.
type refused struct {
	reason string
	names  []string
}

// CountKeyExchanges starts a Tally of key exchanges.
func CountKeyExchanges(trust judgement.Trust) *Tally {
	return &Tally{trust: trust, counts: trust.HasKEM, standard: catalogue.HasKEM}
}

// CountSignatures starts a Tally of signature algorithms, or of the keys that
// sign.
func CountSignatures(trust judgement.Trust) *Tally {
	return &Tally{trust: trust, counts: trust.HasSignature, standard: catalogue.HasSignature}
}

// Add counts one algorithm. The same name twice is listed once.
func (t *Tally) Add(name string, primitives []string) {
	if t.counts(primitives) {
		if !slices.Contains(t.Names, name) {
			t.Names = append(t.Names, name)
		}
		return
	}
	t.Classical = true
	if !t.standard(primitives) {
		t.older = true
		return
	}
	entry, _ := t.trust.Refusal(primitives)
	for i := range t.refused {
		if t.refused[i].reason == entry.Reason {
			if !slices.Contains(t.refused[i].names, name) {
				t.refused[i].names = append(t.refused[i].names, name)
			}
			return
		}
	}
	t.refused = append(t.refused, refused{entry.Reason, []string{name}})
}

// AddOlder records a way in that has no post-quantum algorithms at all, such
// as TLS 1.2.
func (t *Tally) AddOlder() { t.Classical, t.older = true, true }

// Any says whether anything offered counts as post-quantum.
func (t *Tally) Any() bool { return len(t.Names) > 0 }

// List is the names that count, as a sentence has them.
func (t *Tally) List() string { return strings.Join(t.Names, ", ") }

// Refused says why the algorithms that are not trusted do not count, "" if
// there are none.
func (t *Tally) Refused() string {
	texts := []string{}
	for _, r := range t.refused {
		texts = append(texts, judgement.NotTrusted(r.names, r.reason))
	}
	return strings.Join(texts, "; ")
}

// Without is the reason that nothing offered counts: that what would have is
// not trusted, or else the plain reason given.
func (t *Tally) Without(plain string) string {
	if refused := t.Refused(); refused != "" {
		return refused
	}
	return plain
}

// Decide turns what a scan found into the summary lines, for the protocols
// that offer post-quantum key exchanges: keys are the key exchanges offered,
// of which at least one counts as post-quantum, signatures are the kinds of
// signature or host key, and label names the line about them ("Host key").
//
// It is here so that every subject that has such key exchanges (TLS, SSH)
// words its summary the same way.
func Decide(keys, signatures *Tally, label string) Summary {
	result := Summary{CertificateLabel: label, Certificate: Proof(signatures)}
	if keys.Classical {
		also := []string{}
		if keys.older {
			also = append(also, "older key exchange")
		}
		for _, r := range keys.refused {
			also = append(also, strings.Join(r.names, ", ")+" ("+judgement.NotTrustedReason+": "+r.reason+")")
		}
		result.Harvest = judgement.Line{State: judgement.PartlyProtected, Reason: "offers " + keys.List() + "; still accepts " + strings.Join(also, " and ")}
	} else {
		result.Harvest = judgement.Line{State: judgement.Protected, Reason: keys.List()}
	}
	switch {
	case signatures.Any() && !signatures.Classical && !keys.Classical:
		result.Status.State = judgement.PQCSafe
	case signatures.Any():
		result.Status.State = judgement.PQCCapable
	default:
		result.Status.State = judgement.NotYet
	}
	return result
}

// Proof words the line about certificates or host keys, from the kinds of
// signature an end can prove itself with.
func Proof(signatures *Tally) judgement.Line {
	line := judgement.Line{State: judgement.Unknown, Reason: signatures.Refused()}
	switch {
	case signatures.Any() && signatures.Classical:
		line.State = judgement.ProofBoth
	case signatures.Any():
		line.State = judgement.ProofPostQuantum
	case signatures.Classical:
		line.State = judgement.ProofClassical
	}
	return line
}

// SignatureKinds counts TLS signature schemes: post-quantum ones (ML-DSA or
// SLH-DSA) and the rest.
func SignatureKinds(trust judgement.Trust, schemes []tlsreport.SchemeReport) *Tally {
	kinds := CountSignatures(trust)
	for _, scheme := range schemes {
		kinds.Add(scheme.Name, scheme.Primitives)
	}
	return kinds
}
