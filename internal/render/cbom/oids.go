package cbom

// This file gives each algorithm its object identifier (OID), CycloneDX's
// cryptoProperties.oid: the registered number that names an algorithm
// exactly, which other tools read more reliably than our names.
//
// The rule: an OID is given only where a registered one names exactly this
// algorithm. Where none does, the field stays empty, because a near miss
// is worse than nothing: tools trust the number over the name. So these
// get none:
//
//   - key exchanges other than plain X25519, X448 and ML-KEM: elliptic
//     curve and finite-field Diffie-Hellman have only the OIDs of their
//     keys and curves, an SSH key exchange also includes a hash, and the
//     hybrids (X25519MLKEM768 and so on) have only draft OIDs;
//   - ciphers in CTR mode, and ciphers without a registered OID (Twofish,
//     Serpent, Blowfish, CAST-128, IDEA, SEED, DES-40, NULL);
//   - OpenSSH's chacha20-poly1305@openssh.com, which is not the standard
//     ChaCha20-Poly1305 construction;
//   - shortened MACs (hmac-sha1-96, IKE's HMAC-SHA2-256-128 and so on),
//     UMAC, AES-CMAC, AES-XCBC and HMAC-RIPEMD-160 (no registered OID
//     could be confirmed);
//   - the TLS 1.2 PRF;
//   - signatures of FIDO security keys (sk-ecdsa..., sk-ssh-ed25519...),
//     which sign more than the message;
//   - hybrid (composite) signatures.
//
// The numbers come from NIST's register of computer security objects
// (2.16.840.1.101.3.4: AES, SHA-2, ML-KEM, ML-DSA, DSA with SHA-2), RSA's
// PKCS standards (1.2.840.113549: RSA, HMAC, RC4, 3DES, HKDF and
// ChaCha20-Poly1305 in RFC 8619 and RFC 8103), ANSI X9.62 (1.2.840.10045:
// ECDSA, elliptic curve keys), X9.57 (1.2.840.10040: DSA), RFC 8410
// (1.3.101: X25519, X448, Ed25519, Ed448), RFC 3657 (Camellia), RFC 5794
// (ARIA), the IPsec arc (1.3.6.1.5.5.8.1.1: HMAC-MD5) and OIW (1.3.14.3.2:
// SHA-1, DES). Each number was checked when it was added: OpenSSL 3.5
// names every one except ChaCha20-Poly1305 and HKDF, which were checked
// in RFC 8103 and RFC 8619. The tests pin them, so a change shows.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/judge/certinfo"
)

// cipherOIDs are the ciphers with a mode, keyed "cipher mode".
var cipherOIDs = map[string]string{
	"AES-128 CBC":      "2.16.840.1.101.3.4.1.2",
	"AES-128 GCM":      "2.16.840.1.101.3.4.1.6",
	"AES-128 CCM":      "2.16.840.1.101.3.4.1.7",
	"AES-192 CBC":      "2.16.840.1.101.3.4.1.22",
	"AES-192 GCM":      "2.16.840.1.101.3.4.1.26",
	"AES-192 CCM":      "2.16.840.1.101.3.4.1.27",
	"AES-256 CBC":      "2.16.840.1.101.3.4.1.42",
	"AES-256 GCM":      "2.16.840.1.101.3.4.1.46",
	"AES-256 CCM":      "2.16.840.1.101.3.4.1.47",
	"Camellia-128 CBC": "1.2.392.200011.61.1.1.1.2",
	"Camellia-192 CBC": "1.2.392.200011.61.1.1.1.3",
	"Camellia-256 CBC": "1.2.392.200011.61.1.1.1.4",
	"ARIA-128 CBC":     "1.2.410.200046.1.1.2",
	"ARIA-256 CBC":     "1.2.410.200046.1.1.12",
	"ARIA-128 GCM":     "1.2.410.200046.1.1.34",
	"ARIA-256 GCM":     "1.2.410.200046.1.1.36",
	"3DES CBC":         "1.2.840.113549.3.7",
	"DES CBC":          "1.3.14.3.2.7",
}

// hashOIDs are the hash functions.
var hashOIDs = map[string]string{
	"MD5":     "1.2.840.113549.2.5",
	"SHA-1":   "1.3.14.3.2.26",
	"SHA-224": "2.16.840.1.101.3.4.2.4",
	"SHA-256": "2.16.840.1.101.3.4.2.1",
	"SHA-384": "2.16.840.1.101.3.4.2.2",
	"SHA-512": "2.16.840.1.101.3.4.2.3",
}

// hmacOIDs are HMAC with each hash, keyed by the hash.
var hmacOIDs = map[string]string{
	"MD5":     "1.3.6.1.5.5.8.1.1",
	"SHA-1":   "1.2.840.113549.2.7",
	"SHA-224": "1.2.840.113549.2.8",
	"SHA-256": "1.2.840.113549.2.9",
	"SHA-384": "1.2.840.113549.2.10",
	"SHA-512": "1.2.840.113549.2.11",
}

// hkdfOIDs are HKDF with each hash (RFC 8619).
var hkdfOIDs = map[string]string{
	"SHA-256": "1.2.840.113549.1.9.16.3.28",
	"SHA-384": "1.2.840.113549.1.9.16.3.29",
	"SHA-512": "1.2.840.113549.1.9.16.3.30",
}

// signatureOIDs are the signatures made with a hash, keyed "kind hash".
var signatureOIDs = map[string]string{
	"RSA MD2":       "1.2.840.113549.1.1.2",
	"RSA MD5":       "1.2.840.113549.1.1.4",
	"RSA SHA-1":     "1.2.840.113549.1.1.5",
	"RSA SHA-224":   "1.2.840.113549.1.1.14",
	"RSA SHA-256":   "1.2.840.113549.1.1.11",
	"RSA SHA-384":   "1.2.840.113549.1.1.12",
	"RSA SHA-512":   "1.2.840.113549.1.1.13",
	"ECDSA SHA-1":   "1.2.840.10045.4.1",
	"ECDSA SHA-224": "1.2.840.10045.4.3.1",
	"ECDSA SHA-256": "1.2.840.10045.4.3.2",
	"ECDSA SHA-384": "1.2.840.10045.4.3.3",
	"ECDSA SHA-512": "1.2.840.10045.4.3.4",
	"DSA SHA-1":     "1.2.840.10040.4.3",
	"DSA SHA-224":   "2.16.840.1.101.3.4.3.1",
	"DSA SHA-256":   "2.16.840.1.101.3.4.3.2",
	"DSA SHA-384":   "2.16.840.1.101.3.4.3.3",
	"DSA SHA-512":   "2.16.840.1.101.3.4.3.4",
}

// wholeOIDs are algorithms named completely by one primitive: the
// Edwards and Montgomery curve algorithms, and the post-quantum ones.
var wholeOIDs = map[string]string{
	"X25519":      "1.3.101.110",
	"X448":        "1.3.101.111",
	"Ed25519":     "1.3.101.112",
	"Ed448":       "1.3.101.113",
	"ML-KEM-512":  "2.16.840.1.101.3.4.4.1",
	"ML-KEM-768":  "2.16.840.1.101.3.4.4.2",
	"ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
	"ML-DSA-44":   "2.16.840.1.101.3.4.3.17",
	"ML-DSA-65":   "2.16.840.1.101.3.4.3.18",
	"ML-DSA-87":   "2.16.840.1.101.3.4.3.19",
}

// The twelve SLH-DSA parameter sets are named completely by one primitive
// too.
func init() {
	for oid, name := range certinfo.SLHDSAByOID {
		wholeOIDs[name] = oid
	}
}

// Other single OIDs.
const (
	oidRSAEncryption    = "1.2.840.113549.1.1.1"  // an RSA key, and RSA (PKCS #1 v1.5) encryption
	oidRSASSAPSS        = "1.2.840.113549.1.1.10" // RSA-PSS signatures (the hash is a parameter)
	oidECPublicKey      = "1.2.840.10045.2.1"     // an elliptic curve key (the curve is a parameter)
	oidDSA              = "1.2.840.10040.4.1"     // a DSA key
	oidRC4              = "1.2.840.113549.3.4"
	oidChaCha20Poly1305 = "1.2.840.113549.1.9.16.3.18" // RFC 8103
)

// hashIn finds the hash among the primitives ("SHA-256", or "SHA-256"
// within "HMAC-SHA-256"), or "".
func hashIn(primitives []string) string {
	for _, primitive := range primitives {
		name := strings.TrimPrefix(primitive, "HMAC-")
		if _, found := hashOIDs[name]; found || name == "MD2" {
			return name
		}
	}
	return ""
}

// isShortenedMAC says whether a MAC's name says its tag is cut short:
// SSH's "hmac-sha1-96", IKE's "HMAC-SHA1-96" and "HMAC-SHA2-256-128".
func isShortenedMAC(name string) bool {
	name = strings.ToLower(name)
	for _, ending := range []string{"-256-128", "-384-192", "-512-256"} {
		if strings.HasSuffix(name, ending) {
			return true
		}
	}
	return strings.Contains(name, "-96")
}

// oidOf gives an algorithm's OID, or "" when no registered one names it
// exactly (see the top of this file). role, name and primitives are those
// of the algorithm component (see describe.go).
func oidOf(role, name string, primitives []string) string {
	// Algorithms named by one primitive. Several primitives mean a
	// hybrid, or (SSH) a key exchange with its hash: no OID.
	if len(primitives) == 1 && wholeOIDs[primitives[0]] != "" {
		if strings.HasPrefix(name, "sk-") {
			return "" // FIDO security key signatures
		}
		return wholeOIDs[primitives[0]]
	}

	switch role {
	case roleEncryption:
		switch {
		case contains(primitives, "ChaCha20-Poly1305"):
			if strings.Contains(name, "@openssh.com") {
				return ""
			}
			return oidChaCha20Poly1305
		case contains(primitives, "RC4"):
			return oidRC4
		}
		mode := strings.ToUpper(modeOf(primitives)) // GCM-8 and GCM-12 are GCM, and so on
		if mode == "" && (contains(primitives, "3DES") || contains(primitives, "DES")) {
			mode = "CBC" // IKE's DES and 3DES are always CBC (RFC 2405, RFC 2451)
		}
		for _, primitive := range primitives {
			if oid, found := cipherOIDs[primitive+" "+mode]; found {
				return oid
			}
		}
	case roleMAC:
		if isShortenedMAC(name) {
			return ""
		}
		return hmacOIDs[hashIn(primitives)]
	case roleKDF:
		if strings.HasPrefix(name, "HKDF-") {
			return hkdfOIDs[hashIn(primitives)]
		}
	case roleHash:
		return hashOIDs[hashIn(primitives)]
	case roleSignature:
		if strings.HasPrefix(name, "sk-") {
			return ""
		}
		for _, primitive := range primitives {
			if strings.HasPrefix(primitive, "ML-DSA") || strings.HasPrefix(primitive, "SLH-DSA") {
				return "" // a hybrid: the single ones were handled above
			}
		}
		// A key used for signing, without a hash ("RSA 2048", a key the
		// host scan found): the OID of its key type names it exactly.
		if hashIn(primitives) == "" {
			return keyOID(primitives)
		}
		switch {
		case contains(primitives, "RSA-PSS"):
			return oidRSASSAPSS
		case contains(primitives, "ECDSA"):
			return signatureOIDs["ECDSA "+hashIn(primitives)]
		case contains(primitives, "DSA"):
			return signatureOIDs["DSA "+hashIn(primitives)]
		case contains(primitives, "RSA"):
			return signatureOIDs["RSA "+hashIn(primitives)]
		}
	case roleKey:
		return keyOID(primitives)
	case roleKeyTransport:
		return oidRSAEncryption
	}
	return ""
}

// keyOID gives the OID of a public key's algorithm, from its primitives
// (see certinfo.KeyPrimitives): RSA, ECDSA (an elliptic curve key, the curve
// given separately), DSA, or one named by one primitive (Ed25519, ML-DSA).
func keyOID(primitives []string) string {
	switch {
	case contains(primitives, "RSA"):
		return oidRSAEncryption
	case contains(primitives, "ECDSA"):
		return oidECPublicKey
	case contains(primitives, "DSA"):
		return oidDSA
	case len(primitives) == 1:
		return wholeOIDs[primitives[0]]
	}
	return ""
}
