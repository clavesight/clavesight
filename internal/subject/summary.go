package subject

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// Decide turns what a scan found into the summary lines, for the protocols
// that offer post-quantum key exchanges: names are the post-quantum key
// exchanges found (at least one), classicalAccepted says whether classical
// ones are accepted too, postSig and classicalSig say whether post-quantum
// and classical signatures are offered, and label names the line about them
// ("Host key").
//
// It is here so that every subject that has such key exchanges (TLS, SSH,
// IKE) words its summary the same way.
func Decide(names []string, classicalAccepted, postSig, classicalSig bool, label string) Summary {
	list := strings.Join(names, ", ")
	result := Summary{CertificateLabel: label, Certificate: Proof(postSig, classicalSig)}
	if classicalAccepted {
		result.Harvest = judgement.Line{State: judgement.PartlyProtected, Reason: "offers " + list + "; still accepts older key exchange"}
	} else {
		result.Harvest = judgement.Line{State: judgement.Protected, Reason: list}
	}
	switch {
	case postSig && !classicalSig && !classicalAccepted:
		result.Status.State = judgement.PQCSafe
	case postSig:
		result.Status.State = judgement.PQCCapable
	default:
		result.Status.State = judgement.NotYet
	}
	return result
}

// Proof words the line about certificates or host keys, from the kinds of
// signature an end can prove itself with.
func Proof(post, classical bool) judgement.Line {
	switch {
	case post && classical:
		return judgement.Line{State: judgement.ProofBoth}
	case post:
		return judgement.Line{State: judgement.ProofPostQuantum}
	case classical:
		return judgement.Line{State: judgement.ProofClassical}
	}
	return judgement.Line{State: judgement.Unknown}
}

// IsPostQuantumSignature says whether an algorithm's primitives include a
// post-quantum signature (ML-DSA or SLH-DSA).
func IsPostQuantumSignature(primitives []string) bool {
	for _, p := range primitives {
		if strings.HasPrefix(p, "ML-DSA") || strings.HasPrefix(p, "SLH-DSA") {
			return true
		}
	}
	return false
}

// SignatureKinds says whether TLS signature schemes include post-quantum
// ones (ML-DSA or SLH-DSA) and whether they include classical ones.
func SignatureKinds(schemes []tlsreport.SchemeReport) (post, classical bool) {
	for _, scheme := range schemes {
		if IsPostQuantumSignature(scheme.Primitives) {
			post = true
		} else {
			classical = true
		}
	}
	return post, classical
}
