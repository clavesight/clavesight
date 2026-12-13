package cbom

import (
	"strconv"
	"strings"
)

// This file describes an algorithm in CycloneDX's terms, working from
// what it is used for (its "role") and the primitives the scanners recorded
// for it (see each scanner's registry.go).

// Roles: what an algorithm is used for.
const (
	roleKeyExchange  = "key exchange"  // TLS groups, SSH kex, IKE KE
	roleSignature    = "signature"     // signature schemes, host key algorithms
	roleKey          = "key"           // the algorithm of a public key
	roleKeyTransport = "key transport" // TLS RSA key transport
	roleEncryption   = "encryption"    // IKE encryption, SSH ciphers
	roleMAC          = "mac"           // IKE integrity and PRF, SSH MACs
	roleHash         = "hash"          // IKE signature hashes
	roleKDF          = "kdf"           // TLS key derivation (HKDF, the TLS 1.2 PRF)
)

// curveNames gives the CycloneDX name for each elliptic curve primitive.
// CycloneDX recommends the names used at https://neuromancer.sk/std/.
var curveNames = map[string]string{
	"P-192":           "nist/P-192",
	"P-224":           "nist/P-224",
	"P-256":           "nist/P-256",
	"P-384":           "nist/P-384",
	"P-521":           "nist/P-521",
	"X25519":          "other/Curve25519",
	"X448":            "other/Curve448",
	"Ed25519":         "other/Ed25519",
	"Ed448":           "other/Ed448",
	"secp256k1":       "secg/secp256k1",
	"brainpoolP224r1": "brainpool/brainpoolP224r1",
	"brainpoolP256r1": "brainpool/brainpoolP256r1",
	"brainpoolP384r1": "brainpool/brainpoolP384r1",
	"brainpoolP512r1": "brainpool/brainpoolP512r1",
}

// postQuantumLevels gives the NIST post-quantum security category of each
// standardised post-quantum primitive (FIPS 203 and FIPS 204; SLH-DSA's,
// FIPS 205, are added in levels.go).
var postQuantumLevels = map[string]int{
	"ML-KEM-512":  1,
	"ML-KEM-768":  3,
	"ML-KEM-1024": 5,
	"ML-DSA-44":   2,
	"ML-DSA-65":   3,
	"ML-DSA-87":   5,
}

// unratedPrimitives are primitives with no NIST post-quantum category
// that may still resist quantum attack (or are unknown), so no level is
// given at all rather than 0.
var unratedPrimitives = map[string]bool{
	"sntrup761":           true, // post-quantum, but not NIST-standardised
	"Kyber-draft":         true, // pre-standard version of ML-KEM
	"Pre-standard-ML-KEM": true, // ML-KEM under a number from before IANA's
	"GSS-API":             true, // Kerberos: depends on what Kerberos uses
}

// describeAlgorithm fills in CycloneDX's algorithm properties.
func describeAlgorithm(role string, primitives []string, parameterSet string) *AlgorithmProperties {
	p := &AlgorithmProperties{
		Primitive:              "unknown",
		ParameterSetIdentifier: parameterSet,
		EllipticCurve:          curveOf(primitives),
		Mode:                   modeOf(primitives),
	}
	if p.ParameterSetIdentifier == "" {
		p.ParameterSetIdentifier = parameterSetOf(primitives)
	}

	switch role {
	case roleKeyExchange:
		if isKEM(primitives) {
			p.Primitive = "kem"
			p.CryptoFunctions = []string{"keygen", "encapsulate", "decapsulate"}
		} else {
			p.Primitive = "key-agree"
			p.CryptoFunctions = []string{"keygen", "keyderive"}
		}
	case roleSignature:
		p.Primitive = "signature"
		p.CryptoFunctions = []string{"sign", "verify"}
	case roleKey:
		// RSA keys can both sign and encrypt; the others only sign.
		if contains(primitives, "RSA") {
			p.Primitive = "pke"
		} else {
			p.Primitive = "signature"
		}
	case roleKeyTransport:
		p.Primitive = "pke"
		p.CryptoFunctions = []string{"encrypt", "decrypt"}
	case roleEncryption:
		switch {
		case p.Mode == "gcm" || p.Mode == "ccm" || contains(primitives, "ChaCha20-Poly1305"):
			p.Primitive = "ae" // authenticated encryption
		case contains(primitives, "NULL-cipher"):
			p.Primitive = "other"
		case contains(primitives, "RC4"):
			p.Primitive = "stream-cipher"
		default:
			p.Primitive = "block-cipher"
		}
		p.CryptoFunctions = []string{"encrypt", "decrypt"}
	case roleMAC:
		p.Primitive = "mac"
		p.CryptoFunctions = []string{"tag"}
	case roleHash:
		p.Primitive = "hash"
		p.CryptoFunctions = []string{"digest"}
	case roleKDF:
		p.Primitive = "kdf"
		p.CryptoFunctions = []string{"keyderive"}
	}

	if contains(primitives, "PKCS1-v1.5") {
		p.Padding = "pkcs1v15"
	}

	p.AlgorithmFamily = familyOf(role, primitives)
	p.ClassicalSecurityLevel = classicalLevel(role, primitives)

	// The post-quantum level matters for public-key algorithms only.
	switch role {
	case roleKeyExchange, roleSignature, roleKey, roleKeyTransport:
		p.NISTQuantumSecurityLevel = quantumLevel(primitives)
	}
	return p
}

// isKEM says whether a key exchange is a key encapsulation mechanism:
// anything post-quantum, including hybrids.
func isKEM(primitives []string) bool {
	for _, primitive := range primitives {
		if strings.HasPrefix(primitive, "ML-KEM") || primitive == "Kyber-draft" || primitive == "Pre-standard-ML-KEM" || primitive == "sntrup761" {
			return true
		}
	}
	return false
}

// quantumLevel gives the NIST post-quantum category: the post-quantum
// part's level for post-quantum and hybrid algorithms, 0 for classical
// algorithms (which a quantum computer could break), or nil if unknown.
func quantumLevel(primitives []string) *int {
	if len(primitives) == 0 {
		return nil
	}
	level := 0
	for _, primitive := range primitives {
		if unratedPrimitives[primitive] {
			return nil
		}
		if postQuantumLevels[primitive] > level {
			level = postQuantumLevels[primitive]
		}
	}
	return &level
}

// curveOf finds the elliptic curve among the primitives, if any.
func curveOf(primitives []string) string {
	for _, primitive := range primitives {
		if name, found := curveNames[primitive]; found {
			return name
		}
	}
	return ""
}

// modeOf finds the block cipher mode among the primitives, if any.
func modeOf(primitives []string) string {
	for _, primitive := range primitives {
		switch primitive {
		case "CBC":
			return "cbc"
		case "GCM", "GCM-8", "GCM-12":
			return "gcm"
		case "CCM", "CCM-8", "CCM-12":
			return "ccm"
		case "CTR":
			return "ctr"
		}
	}
	return ""
}

// parameterSetOf finds a parameter set among the primitives: "768" for
// ML-KEM-768, "65" for ML-DSA-65, "2048" for FFDH-2048, and the key size
// of a block cipher: "128" for AES-128.
func parameterSetOf(primitives []string) string {
	for _, primitive := range primitives {
		for _, prefix := range []string{"ML-KEM-", "ML-DSA-", "FFDH-", "AES-", "ARIA-", "Camellia-"} {
			number := strings.TrimPrefix(primitive, prefix)
			if number == primitive {
				continue // not this prefix
			}
			if _, err := strconv.Atoi(number); err == nil {
				return number
			}
		}
	}
	return ""
}

// contains says whether a list holds an item.
func contains(list []string, item string) bool {
	for _, x := range list {
		if x == item {
			return true
		}
	}
	return false
}
