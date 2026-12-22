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

	order    Fallback // what InOrder answers
	decided  bool     // whether an algorithm has settled it
	refused  []string // the ones that would count but are not trusted
	older    bool     // something that is not post-quantum at all is offered
	open     bool     // so is a connection with no encryption
	trust    judgement.Trust
	counts   func([]string) bool // whether an algorithm of these primitives counts
	standard func([]string) bool // whether it would, if everything were trusted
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
	// The first algorithm decides the order, unless it is a post-quantum one
	// that does not count (a draft, or one not trusted): then the next does.
	switch {
	case t.decided:
	case t.counts(primitives):
		t.order, t.decided = IsFallback, true
	case !slices.ContainsFunc(primitives, catalogue.IsKEMOrDraft):
		t.decided = true
	}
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
	if !slices.Contains(t.refused, name) {
		t.refused = append(t.refused, name)
	}
}

// AddOlder records a way in that has no post-quantum algorithms at all, such
// as TLS 1.2.
func (t *Tally) AddOlder() { t.Classical, t.older = true, true }

// AddProtection records what the connection itself can be protected with, from
// the primitives of a cipher, a cipher suite or another way in: one that
// encrypts nothing is no fallback, whatever the key exchange.
func (t *Tally) AddProtection(primitives []string) {
	if slices.Contains(primitives, "NULL-cipher") || slices.Contains(primitives, "VNC-no-encryption") {
		t.open = true
	}
}

// Any says whether anything offered counts as post-quantum.
func (t *Tally) Any() bool { return len(t.Names) > 0 }

// InOrder and IfAny are FallbackInOrder and FallbackIfAny for the key
// exchanges counted. The policy's Trust says what counts here, as in the rest
// of the summary, and its rules do there.
func (t *Tally) InOrder() Fallback { return t.order }

func (t *Tally) IfAny() Fallback {
	if t.Any() {
		return IsFallback
	}
	return NotFallback
}

// List is the names that count, as a sentence has them.
func (t *Tally) List() string { return strings.Join(t.Names, ", ") }

// Refused says why the algorithms that are not trusted do not count, "" if
// there are none.
func (t *Tally) Refused() string {
	if len(t.refused) == 0 {
		return ""
	}
	return judgement.NotTrusted(t.refused)
}

// Without is the reason that nothing offered counts: that what would have is
// not trusted, or else the plain reason given.
func (t *Tally) Without(plain string) string {
	if refused := t.Refused(); refused != "" {
		return refused
	}
	return plain
}

// KeyExchangeLine words the line about key exchange, for the protocols that offer
// post-quantum ones: keys are those offered, of which at least one counts, and
// order says whether a client that prefers it gets it.
//
// A fallback is to classical encryption. An end that also accepts connections
// with no encryption at all gets a word of its own, whatever else it does: what
// they carry can be read today, without a quantum computer.
//
// It is here so that every subject that has such key exchanges (TLS, SSH, IKE)
// words its summary the same way.
func KeyExchangeLine(keys *Tally, order Fallback) judgement.Line {
	if keys.open {
		return judgement.Line{State: judgement.EncryptionOptional, Reason: "accepts " + keys.List() + ", but also connections with no encryption"}
	}
	if !keys.Classical {
		return judgement.Line{State: judgement.PQOnly, Reason: keys.List()}
	}
	switch order {
	case NotFallback:
		return judgement.Line{State: judgement.ClassicalPreferred, Reason: "accepts " + keys.List() + ", but puts classical key exchange first"}
	case FallbackUnknown:
		return judgement.Line{State: judgement.Unknown, Reason: "accepts " + keys.List() + ", but the order of preference could not be determined"}
	}
	also := []string{}
	if keys.older {
		also = append(also, "classical key exchange")
	}
	if len(keys.refused) > 0 {
		also = append(also, strings.Join(keys.refused, ", ")+" ("+judgement.NotTrustedReason+")")
	}
	return judgement.Line{State: judgement.PQWithFallback, Reason: keys.List() + "; also accepts " + strings.Join(also, " and ")}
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
