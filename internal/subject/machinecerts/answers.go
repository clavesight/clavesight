package machinecerts

// Whether a certificate is post-quantum, and the certificates' entries in the
// readiness summary.
//
// Design decisions:
//
//   - A certificate's key and signature are judged separately: a
//     certificate can have an RSA key and an ML-DSA signature.
//   - A chain whose issuer is not in the machine's stores is judged as far as
//     it goes, and is never "yes".
//   - An expired certificate is listed, marked, and not judged.
//   - The answer is its own, "Certificates", and is not part of TLS or SSH.

import (
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
)

// postQuantum says whether the primitives of a key or signature are
// post-quantum: "yes", "no", or "" if not recognised (an algorithm the
// policy does not know, such as SLH-DSA or a composite one).
// One that the policy file does not trust is a "no".
func postQuantum(trust judgement.Trust, primitives []string) string {
	if len(primitives) == 0 {
		return ""
	}
	if trust.HasSignature(primitives) {
		return hostreport.ReadyYes
	}
	return hostreport.ReadyNo
}

// postQuantumAnswer works out a certificate's answer from its key, its
// signature and its chain (see the file's comment), and says why.
func postQuantumAnswer(trust judgement.Trust, c certreport.MachineCertificate) (answer, why string) {
	yes, no, unknown := 0, 0, 0
	parts := []string{}
	add := func(what string, primitives []string) {
		switch postQuantum(trust, primitives) {
		case hostreport.ReadyYes:
			yes++
			parts = append(parts, what+" post-quantum")
		case hostreport.ReadyNo:
			no++
			if _, refused := trust.Refusal(primitives); refused {
				parts = append(parts, what+" "+judgement.NotTrustedReason)
			} else {
				parts = append(parts, what+" classical")
			}
		default:
			unknown++
			parts = append(parts, what+" not recognised")
		}
	}
	keyOf := func(k certinfo.PublicKeyReport) []string {
		return certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve)
	}
	add("key "+c.PublicKey.Text(), keyOf(c.PublicKey))
	if !c.SelfSigned {
		add("signature "+certinfo.SignatureName(c.SignatureAlgorithm), certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
	}
	for _, link := range c.Chain {
		name := "issuer " + certinfo.ShortCertificateName(link.Subject, nil, link.SHA256Fingerprint)
		add(name+" key "+link.PublicKey.Text(), keyOf(link.PublicKey))
		if !link.Root {
			add(name+" signature "+certinfo.SignatureName(link.SignatureAlgorithm), certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
		}
	}
	switch {
	case yes > 0 && no == 0 && unknown == 0:
		answer = hostreport.ReadyYes
	case yes > 0:
		answer = hostreport.ReadyPartly
	case no > 0:
		answer = hostreport.ReadyNo
	default:
		answer = hostreport.ReadyUnknown
	}
	if !c.ChainComplete && !c.SelfSigned {
		parts = append(parts, "the issuer is not in the machine's stores, so the chain above is not known")
		if answer == hostreport.ReadyYes {
			answer = hostreport.ReadyPartly
		}
	}
	return answer, strings.Join(parts, "; ")
}

// certificateParts are the certificates' entries in the readiness summary.
// Expired ones are not counted.
func certificateParts(certificates []certreport.MachineCertificate) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, c := range certificates {
		if c.Expired {
			continue
		}
		part := hostreport.PQPart{Protocol: hostreport.AnswerCertificate, Item: c.SHA256Fingerprint, What: certinfo.ShortCertificateName(c.Subject, c.DNSNames, c.SHA256Fingerprint) + " (" + c.KeyLocationText() + ")",
			Path: c.Store, In: c.Container, PostQuantum: c.PostQuantum, Why: c.Why}
		if len(c.UsedBy) > 0 {
			names := []string{}
			for _, s := range c.UsedBy {
				names = append(names, s.Service)
			}
			part.Programs = slices.Compact(sortedCopy(names))
			part.Use = bestUse(c.UsedBy)
		}
		parts = append(parts, part)
	}
	return parts
}

// sortedCopy returns a sorted copy of a list.
func sortedCopy(list []string) []string {
	sorted := append([]string{}, list...)
	sort.Strings(sorted)
	return sorted
}

// bestUse is the strongest use among the services: listening, then
// running, then not seen ("" if running programs were not checked).
func bestUse(services []certreport.Service) string {
	best := ""
	for _, s := range services {
		switch {
		case s.Use == hostreport.UseListening:
			return hostreport.UseListening
		case s.Use == hostreport.UseRunning:
			best = hostreport.UseRunning
		case s.Use == hostreport.UseNotSeen && best == "":
			best = hostreport.UseNotSeen
		}
	}
	return best
}
