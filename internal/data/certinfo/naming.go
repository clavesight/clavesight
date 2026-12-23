package certinfo

// This file names keys and certificate signatures, and lists the building
// blocks ("primitives") each is made of. The names are the ones every report
// uses, and the primitives are what a security policy classifies; no
// judgment is made here.

import (
	"fmt"
	"slices"
	"strings"
)

// KeyPrimitives gives the building blocks of a public key (in a certificate
// or an SSH host key). RSA keys are grouped by size, rounded down to a
// standard size: a 3000-bit key counts as "RSA-2048".
func KeyPrimitives(algorithm string, bits int, curve string) []string {
	switch algorithm {
	case "RSA":
		switch {
		case bits >= 4096:
			return []string{"RSA", "RSA-4096"}
		case bits >= 3072:
			return []string{"RSA", "RSA-3072"}
		case bits >= 2048:
			return []string{"RSA", "RSA-2048"}
		case bits >= 1024:
			return []string{"RSA", "RSA-1024"}
		}
		return []string{"RSA", "RSA-below-1024"}
	case "ECDSA":
		// Go names curves "P-256", "P-384" and so on, which are also
		// the primitive names.
		return []string{"ECDSA", curve}
	case "Ed25519":
		return []string{"Ed25519"}
	case "DSA", "ssh-dss":
		return []string{"DSA"}
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return []string{algorithm} // post-quantum; also the TLS scheme primitives
	case "ML-DSA-44+Ed25519", "ML-DSA-65+Ed25519", "ML-DSA-87+Ed448":
		// Composite signing keys: OpenPGP's (the host scan's
		// software-signing keys) and OpenSSH's (ssh-mldsa44-ed25519): a signature needs both halves, so it
		// stays safe while ML-DSA holds; the classical half is not judged
		// on its own, as in a hybrid key exchange.
		before, _, _ := strings.Cut(algorithm, "+")
		return []string{before}
	case "Ed448", "X25519", "X448", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024":
		// Found as private key files on disk (the host scan's inventory), and
		// Ed448 in certificates;
		// also the key exchange and signature scheme primitives.
		return []string{algorithm}
	}
	if isSLHDSA(algorithm) {
		return []string{algorithm} // post-quantum; the parameter set is the primitive
	}
	return nil // unknown: reported as not covered by the policy
}

// CertificateSignaturePrimitives gives the building blocks of a certificate
// signature algorithm, as Go names them: for example "SHA256-RSA",
// "ECDSA-SHA384", "SHA256-RSAPSS" or "Ed25519".
func CertificateSignaturePrimitives(name string) []string {
	switch name {
	case "Ed25519", "Ed448":
		return []string{name}
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		// Post-quantum; checked before the "DSA" test below, which
		// would otherwise take it for classic DSA.
		return []string{name}
	}
	if isSLHDSA(name) { // also before the "DSA" test
		return []string{name}
	}

	primitives := []string{}
	switch {
	case strings.Contains(name, "RSAPSS"):
		primitives = append(primitives, "RSA", "RSA-PSS")
	case strings.Contains(name, "ECDSA"):
		primitives = append(primitives, "ECDSA")
	case strings.Contains(name, "DSA"):
		primitives = append(primitives, "DSA")
	case strings.Contains(name, "RSA"):
		primitives = append(primitives, "RSA", "PKCS1-v1.5")
	}
	switch {
	case strings.Contains(name, "MD2"):
		primitives = append(primitives, "MD2")
	case strings.Contains(name, "MD5"):
		primitives = append(primitives, "MD5")
	case strings.Contains(name, "SHA1"):
		primitives = append(primitives, "SHA-1")
	case strings.Contains(name, "SHA256"):
		primitives = append(primitives, "SHA-256")
	case strings.Contains(name, "SHA384"):
		primitives = append(primitives, "SHA-384")
	case strings.Contains(name, "SHA512"):
		primitives = append(primitives, "SHA-512")
	}
	if len(primitives) < 2 {
		return nil // not recognised: reported as not covered by the policy
	}
	return primitives
}

// SignedCertificatePrimitives describes the signature on a certificate in
// full, for the CBOM: the signature algorithm's building blocks (see
// CertificateSignaturePrimitives) plus the size or curve of the key that
// made it, when the issuer's certificate is known. The name
// "ECDSA-SHA256" does not say which curve signed; the issuer's key does.
// It is not used for classification: the issuer's key is classified on
// the issuer's own certificate, under its own role.
func SignedCertificatePrimitives(signatureAlgorithm string, issuerKey *PublicKeyReport) []string {
	primitives := CertificateSignaturePrimitives(signatureAlgorithm)
	if primitives == nil || issuerKey == nil {
		return primitives
	}
	for _, primitive := range KeyPrimitives(issuerKey.Algorithm, int(issuerKey.Bits), issuerKey.Curve) {
		if !slices.Contains(primitives, primitive) {
			primitives = append(primitives, primitive)
		}
	}
	return primitives
}

// SignatureText names a certificate signature together with the key that
// made it, if known: for example "ECDSA with SHA-256 by ECDSA P-384".
func SignatureText(signatureAlgorithm string, issuerKey *PublicKeyReport) string {
	name := SignatureName(signatureAlgorithm)
	// Nothing to add when the algorithm already names the key fully
	// (Ed25519, ML-DSA-65).
	if issuerKey == nil || KeyText(issuerKey.Algorithm, int(issuerKey.Bits), issuerKey.Curve) == signatureAlgorithm {
		return name
	}
	return name + " by " + KeyText(issuerKey.Algorithm, int(issuerKey.Bits), issuerKey.Curve)
}

// SignatureName turns Go's name for a certificate signature algorithm into
// the words the reports use elsewhere: "SHA256-RSA" becomes "RSA with
// SHA-256", "ECDSA-SHA384" becomes "ECDSA with SHA-384" and "SHA256-RSAPSS"
// becomes "RSA-PSS with SHA-256". A name that already says it all
// ("Ed25519", "ML-DSA-65"), or one not recognised, is kept as it is.
func SignatureName(name string) string {
	primitives := CertificateSignaturePrimitives(name)
	if len(primitives) < 2 {
		return name
	}
	key := primitives[0] // "RSA", "ECDSA" or "DSA"
	if slices.Contains(primitives, "RSA-PSS") {
		key = "RSA-PSS"
	}
	hash := primitives[len(primitives)-1] // "SHA-256", "MD5"...
	return key + " with " + hash
}

// isSLHDSA says whether a name is one of the twelve SLH-DSA parameter sets
// ("SLH-DSA-SHA2-128s").
func isSLHDSA(name string) bool {
	for _, known := range SLHDSAByOID {
		if name == known {
			return true
		}
	}
	return false
}

// KeyText describes a key in a few words, the same way in every report:
// "RSA 2048 bits" and "DSA 1024 bits" (the size is what matters for
// these), "ECDSA P-256" (the curve gives the size) and "Ed25519" or
// "ML-DSA-65" (the name gives it).
func KeyText(algorithm string, bits int, curve string) string {
	switch {
	case curve != "":
		return algorithm + " " + curve
	case bits > 0 && (algorithm == "RSA" || algorithm == "DSA"):
		return fmt.Sprintf("%s %d bits", algorithm, bits)
	}
	return algorithm
}

// KeyAlgorithmName names a key's algorithm, for example "RSA-2048" or
// "ECDSA-P-256".
func KeyAlgorithmName(algorithm string, bits int, curve string) string {
	switch {
	case algorithm == "RSA" && bits > 0:
		return fmt.Sprintf("RSA-%d", bits)
	case algorithm == "ECDSA" && curve != "":
		return "ECDSA-" + curve
	}
	return algorithm
}
