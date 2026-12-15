package subject

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// Decide turns what a scan found into the two summary lines, for the
// protocols that offer post-quantum key exchanges: names are the
// post-quantum key exchanges found (at least one), classicalAccepted says
// whether classical ones are accepted too, postSig and classicalSig say
// whether post-quantum and classical signatures are offered, and
// classicalOnly is what to say when only the signatures hold it back
// ("certificate is classical").
//
// It is here so that every subject that has such key exchanges (TLS, SSH,
// IKE) words its summary the same way.
func Decide(names []string, classicalAccepted, postSig, classicalSig bool, classicalOnly string) Summary {
	list := strings.Join(names, ", ")
	var result Summary
	if classicalAccepted {
		result.Harvest = "partly protected (" + list + "; classical key exchange still accepted)"
	} else {
		result.Harvest = "protected (" + list + ")"
	}
	switch {
	case postSig && !classicalSig && !classicalAccepted:
		result.Status = "PQC safe"
	case postSig:
		result.Status = "PQC capable (classical still accepted)"
	default:
		result.Status = "not yet (" + classicalOnly + ")"
	}
	return result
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
