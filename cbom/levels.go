package cbom

// This file fills in two of CycloneDX's algorithm fields from the
// primitives: algorithmFamily and classicalSecurityLevel. Like the OIDs
// (oids.go), each is given only when it is clear, and left out otherwise.
//
// algorithmFamily must be one of CycloneDX's own list of families
// (cryptography-defs.schema.json): "AES", "SHA-2", "ECDSA", "ECDH",
// "ML-KEM" and so on. The list has no plain "RSA": an RSA signature is
// "RSASSA-PKCS1" or "RSASSA-PSS" and RSA key transport "RSAES-PKCS1", but
// an RSA key on its own, or a hybrid key exchange, fits no family.
//
// classicalSecurityLevel is the strength against ordinary (not quantum)
// computers, in bits: about as hard to break as trying every key of that
// many bits. The values are NIST's (SP 800-57 Part 1, revision 5, tables 2
// and 3):
//
//   - ciphers: their key size, but 112 for 3DES (three-key);
//   - hashes: half their output, for collisions (SHA-256: 128);
//   - RSA and finite-field Diffie-Hellman: 80 for 1024 bits, 112 for 2048,
//     128 for 3072, 192 for 7680 and 256 for 15360. A size in between gets
//     the level of the size below (4096 bits: 128), as NIST's table does;
//   - elliptic curves: half the curve size (P-256: 128; P-521: 256; X448
//     and Ed448: 224);
//   - ML-KEM, ML-DSA and SLH-DSA: the level of their NIST category (FIPS
//     203, 204 and 205): category 1 and 2 are 128, 3 is 192, 5 is 256.
//
// A signature is as strong as the weaker of its key and its hash; a key
// exchange with a hash in its name (SSH's curve25519-sha256) as its key
// exchange; a hybrid (X25519MLKEM768) as its stronger part, since both
// must be broken. Left out: broken algorithms (MD5, SHA-1, RC4, which NIST
// gives no level), MACs and key derivations (NIST gives only lower
// bounds, which depend on the key), anything whose size is not known (an
// RSA signature scheme with no key, AES in IKE's name for Twofish ...).

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// cipherFamilies are the cipher primitives' families; the key size is in
// the name ("AES-128") or below.
var cipherFamilies = map[string]string{
	"AES": "AES", "Camellia": "CAMELLIA", "ARIA": "ARIA", "3DES": "3DES",
	"DES": "DES", "DES-40": "DES", "RC4": "RC4", "ChaCha20-Poly1305": "ChaCha20",
	"SEED": "SEED", "IDEA": "IDEA", "Blowfish": "Blowfish", "Twofish": "Twofish",
	"Serpent": "Serpent", "CAST-128": "CAST5",
}

// cipherLevels are the ciphers whose strength is not their name's size.
var cipherLevels = map[string]int{
	"3DES": 112, "DES": 56, "DES-40": 40, "ChaCha20-Poly1305": 256,
	"SEED": 128, "IDEA": 128, "CAST-128": 128,
}

// curveLevels are the elliptic curves' strengths.
var curveLevels = map[string]int{
	"P-192": 80, "P-224": 112, "P-256": 128, "P-384": 192, "P-521": 256,
	"X25519": 128, "Ed25519": 128, "X448": 224, "Ed448": 224, "secp256k1": 128,
	"brainpoolP224r1": 112, "brainpoolP256r1": 128, "brainpoolP384r1": 192, "brainpoolP512r1": 256,
}

// postQuantumClassical gives ML-KEM's and ML-DSA's classical strength,
// from their NIST category.
var postQuantumClassical = map[string]int{
	"ML-KEM-512": 128, "ML-KEM-768": 192, "ML-KEM-1024": 256,
	"ML-DSA-44": 128, "ML-DSA-65": 192, "ML-DSA-87": 256,
}

// The twelve SLH-DSA parameter sets: the number in the name is the level
// ("SLH-DSA-SHA2-192s" is 192), and the NIST category follows from it
// (FIPS 205: 128 is category 1, 192 is 3, 256 is 5).
func init() {
	for _, name := range tlsscan.SLHDSAByOID {
		for level, category := range map[int]int{128: 1, 192: 3, 256: 5} {
			if strings.Contains(name, "-"+strconv.Itoa(level)) {
				postQuantumClassical[name] = level
				postQuantumLevels[name] = category
			}
		}
	}
}

// hashLevels are the hashes' strength against collisions.
var hashLevels = map[string]int{"SHA-224": 112, "SHA-256": 128, "SHA-384": 192, "SHA-512": 256}

// cipherOf splits a cipher primitive into its family and key size:
// "AES-128" gives "AES" and 128. The size is 0 if the name has none.
func cipherOf(primitive string) (family string, bits int) {
	if found, ok := cipherFamilies[primitive]; ok {
		return found, 0
	}
	name, size, cut := strings.Cut(primitive, "-")
	if !cut {
		return "", 0
	}
	bits, err := strconv.Atoi(size)
	if err != nil {
		return "", 0
	}
	return cipherFamilies[name], bits
}

// familyOf gives an algorithm's family from CycloneDX's list, or "".
func familyOf(role string, primitives []string) string {
	switch role {
	case roleEncryption:
		for _, primitive := range primitives {
			if family, _ := cipherOf(primitive); family != "" {
				return family
			}
		}
	case roleMAC:
		for _, primitive := range primitives {
			switch {
			case strings.HasPrefix(primitive, "HMAC-"), hashLevels[primitive] > 0, primitive == "SHA-1", primitive == "MD5":
				return "HMAC" // a TLS CBC suite's MAC is named by its hash alone
			case strings.HasPrefix(primitive, "UMAC"):
				return "UMAC"
			case primitive == "AES-CMAC":
				return "CMAC"
			}
		}
	case roleKDF:
		return "" // HKDF and the TLS PRF have the same primitives: see addAlgorithm
	case roleHash:
		for _, primitive := range primitives {
			switch {
			case hashLevels[primitive] > 0:
				return "SHA-2"
			case primitive == "SHA-1", primitive == "MD5":
				return primitive
			}
		}
	case roleKeyExchange:
		if len(keyExchangeParts(primitives)) > 1 {
			return "" // a hybrid: no family covers both parts
		}
		for _, primitive := range primitives {
			switch {
			case strings.HasPrefix(primitive, "ML-KEM"):
				return "ML-KEM"
			case strings.HasPrefix(primitive, "FFDH"):
				return "FFDH"
			case curveLevels[primitive] > 0:
				return "ECDH"
			}
		}
	case roleKeyTransport:
		return "RSAES-PKCS1"
	case roleSignature, roleKey:
		switch {
		case contains(primitives, "RSA-PSS"):
			return "RSASSA-PSS"
		case contains(primitives, "PKCS1-v1.5"):
			return "RSASSA-PKCS1"
		case contains(primitives, "ECDSA"):
			return "ECDSA"
		case contains(primitives, "DSA"):
			return "DSA"
		case contains(primitives, "Ed25519"), contains(primitives, "Ed448"):
			return "EdDSA"
		}
		for _, primitive := range primitives {
			if strings.HasPrefix(primitive, "ML-DSA") {
				return "ML-DSA"
			}
			if strings.HasPrefix(primitive, "SLH-DSA") {
				return "SLH-DSA"
			}
		}
	}
	return ""
}

// keyExchangeParts lists the primitives of a key exchange that are a key
// exchange themselves (not its hash).
func keyExchangeParts(primitives []string) []string {
	parts := []string{}
	for _, primitive := range primitives {
		if strings.HasPrefix(primitive, "ML-KEM") || strings.HasPrefix(primitive, "FFDH") ||
			curveLevels[primitive] > 0 || primitive == "sntrup761" || primitive == "Kyber-draft" || primitive == "Pre-standard-ML-KEM" {
			parts = append(parts, primitive)
		}
	}
	return parts
}

// publicKeyLevel gives the strength of one public-key primitive: a curve,
// an RSA or FFDH size ("RSA-2048", "FFDH-3072"), or ML-KEM or ML-DSA. ok is
// false if it is not one, or its strength is not known.
func publicKeyLevel(primitive string) (level int, ok bool) {
	if level, ok := curveLevels[primitive]; ok {
		return level, true
	}
	if level, ok := postQuantumClassical[primitive]; ok {
		return level, true
	}
	for _, prefix := range []string{"RSA-", "FFDH-"} {
		size, found := strings.CutPrefix(primitive, prefix)
		if !found {
			continue
		}
		size, _, _ = strings.Cut(size, "-") // "FFDH-2048-subgroup"
		bits, err := strconv.Atoi(size)
		if err != nil {
			return 0, false // "RSA-below-1024", "FFDH-server-chosen"
		}
		// NIST's table: the level of the largest size listed that is not
		// bigger than this one.
		level := 0
		for _, step := range []struct{ bits, level int }{{1024, 80}, {2048, 112}, {3072, 128}, {7680, 192}, {15360, 256}} {
			if bits >= step.bits {
				level = step.level
			}
		}
		return level, level > 0
	}
	return 0, false
}

// classicalLevel gives an algorithm's classical security level in bits,
// or nil when it is not clear (see the top of this file).
func classicalLevel(role string, primitives []string) *int {
	level := 0
	switch role {
	case roleEncryption:
		for _, primitive := range primitives {
			if fixed, found := cipherLevels[primitive]; found {
				level = fixed
				break
			}
			if family, bits := cipherOf(primitive); family != "" && bits > 0 {
				level = bits
				break
			}
		}
	case roleHash:
		for _, primitive := range primitives {
			level = max(level, hashLevels[primitive])
		}
	case roleKeyExchange:
		// The stronger part of a hybrid; the hash in an SSH name does
		// not count.
		for _, primitive := range keyExchangeParts(primitives) {
			part, ok := publicKeyLevel(primitive)
			if !ok {
				return nil // sntrup761, or a size not known
			}
			level = max(level, part)
		}
	case roleSignature, roleKey:
		// The weaker of the key and the hash; both must be known when the
		// signature has a hash.
		keyLevel, hashLevel, hasHash := 0, 0, false
		for _, primitive := range primitives {
			if part, ok := publicKeyLevel(primitive); ok {
				keyLevel = max(keyLevel, part)
			}
			switch {
			case hashLevels[primitive] > 0:
				hashLevel, hasHash = hashLevels[primitive], true
			case primitive == "SHA-1", primitive == "MD5", primitive == "MD2":
				return nil // broken: NIST gives no level
			}
		}
		level = keyLevel
		if hasHash && hashLevel < level {
			level = hashLevel
		}
	}
	if level == 0 {
		return nil
	}
	return &level
}
