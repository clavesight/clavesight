package subject

// # CLASSICAL KEY EXCHANGE AS A FALLBACK
//
// A server that supports post-quantum key exchange usually accepts classical
// key exchange too, for clients that have nothing else. Whether that is a
// fault depends on one question: does a client that prefers post-quantum get
// it? If it does, only a client without post-quantum gets the classical one,
// and the server has done its part. If it does not, the post-quantum key
// exchange protects nobody, and the server is at fault.
//
// A subject works out the answer from its facts (a Fallback), and judges
// everything classical, and TLS 1.2, through Classify. What the policy then
// says is in its "classical-fallback" rules, so that a policy file can refuse
// fallback. A weak choice, such as P-192, has no rule there and fails as it
// always does.

import (
	"slices"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// Fallback says whether the classical key exchange of an offer is only a
// fallback for those without post-quantum.
type Fallback int

const (
	// NotFallback: there is no post-quantum key exchange, or a classical one
	// is chosen before it.
	NotFallback Fallback = iota
	// IsFallback: whoever prefers post-quantum gets it.
	IsFallback
	// FallbackUnknown: there is post-quantum key exchange, but the scan could
	// not tell which is chosen first.
	FallbackUnknown
)

// OrderUnknownReason is why something could not be judged when the answer is
// FallbackUnknown.
const OrderUnknownReason = "whether post-quantum key exchange is chosen first could not be determined"

// Classify classifies something that may be classical key exchange: an
// algorithm, a cipher suite or a protocol version. use is what it would
// otherwise be judged as ("" for the general rules). If the order is not
// known, an item gets a verdict only if that is the same either way, or if it
// fails even as a fallback; otherwise it is judgement.NotJudged.
func (b Fallback) Classify(c Classifier, protocol, use, name string, primitives []string) judgement.Verdict {
	if b == NotFallback {
		return c.ClassifyAs(protocol, use, name, primitives)
	}
	asFallback := c.ClassifyAs(protocol, UseClassicalFallback, name, primitives)
	if b == IsFallback || asFallback.Classification == judgement.NonCompliant {
		return asFallback
	}
	if c.ClassifyAs(protocol, use, name, primitives).Classification == asFallback.Classification {
		return asFallback
	}
	return judgement.Because(judgement.NotJudged, OrderUnknownReason)
}

// Exchange is one key exchange of an offer, for the functions below.
type Exchange struct {
	Name       string
	Primitives []string
}

// FallbackInOrder is the answer for a list whose order decides: the first is
// chosen if both sides have it, as with an SSH client's list, or a TLS
// server that enforces its own.
func FallbackInOrder(c Classifier, protocol string, offered []Exchange) Fallback {
	for _, exchange := range offered {
		switch {
		case counts(c, protocol, exchange):
			return IsFallback
		case !slices.ContainsFunc(exchange.Primitives, catalogue.IsKEMOrDraft):
			return NotFallback // classical is chosen first
		}
		// Post-quantum, but a draft or one the policy fails: the next decides.
	}
	return NotFallback
}

// FallbackIfAny is the answer for a list whose order does not decide, because
// the other side's does: post-quantum anywhere in it is enough. An SSH server
// is one (RFC 4253, section 7.1), and so is a TLS server that follows the
// client's order.
func FallbackIfAny(c Classifier, protocol string, offered []Exchange) Fallback {
	if slices.ContainsFunc(offered, func(exchange Exchange) bool { return counts(c, protocol, exchange) }) {
		return IsFallback
	}
	return NotFallback
}

// counts says whether an exchange is a post-quantum one that the policy
// accepts. One it fails (a draft, or an algorithm it says not to trust)
// protects nobody in its eyes.
func counts(c Classifier, protocol string, exchange Exchange) bool {
	return catalogue.HasKEM(exchange.Primitives) &&
		c.ClassifyAs(protocol, UseKeyExchange, exchange.Name, exchange.Primitives).Classification != judgement.NonCompliant
}

// MachineTLSFallback is the answer for a setting on a machine that allows
// TLS 1.2 beside TLS 1.3 without saying which key exchange groups are used:
// it rests on what the machine's TLS software can do.
func MachineTLSFallback(report *hostreport.Report) Fallback {
	if report.PQReadiness == nil {
		return FallbackUnknown
	}
	switch report.PQReadiness.Answer(hostreport.AnswerTLS) {
	case hostreport.ReadyYes, hostreport.ReadyPartly:
		return IsFallback
	case hostreport.ReadyNo:
		return NotFallback
	}
	return FallbackUnknown
}

// SettingExchanges is the list of key exchanges a setting allows, as the
// functions above take it.
func SettingExchanges(algorithms []settingreport.Algorithm) []Exchange {
	list := make([]Exchange, 0, len(algorithms))
	for _, algorithm := range algorithms {
		list = append(list, Exchange{Name: algorithm.Name, Primitives: algorithm.Primitives})
	}
	return list
}
