package cbom

// This file adds the parts of a TLS cipher suite as algorithm components,
// so that each suite in the CBOM can point at them (CycloneDX's
// cipherSuite "algorithms" list).
//
// A suite name says what it uses: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA is
// AES-128 in CBC mode, with HMAC-SHA-1 to protect the messages. The
// scanner has already turned the name into primitives (see tlsscan's
// cipherSuitePrimitives); this file puts them back together as:
//
//   - the cipher, with its mode: "AES-128-GCM", "3DES-CBC", "RC4",
//     "ChaCha20-Poly1305", "NULL-cipher" (no encryption at all);
//   - for suites that are not authenticated encryption (CBC, RC4, NULL),
//     the MAC: "HMAC-SHA-1", "HMAC-SHA-256" ...;
//   - for authenticated encryption suites (GCM, CCM, ChaCha20-Poly1305),
//     which need no MAC, the hash in the name instead, which derives the
//     keys: "HKDF-SHA-256" in TLS 1.3, "TLS-PRF-SHA-256" before it;
//   - for RSA key transport suites, "RSA key transport".
//
// The key exchange groups and signature schemes are not repeated here:
// the protocol component already points at them.
//
// These components are not classified one by one: the policy rates the
// suite as a whole, and that rating is in the protocol component's
// clavesight:cipher-suite property.

import "strings"

// suiteCiphers are the cipher primitives a suite can name.
var suiteCiphers = []string{
	"ChaCha20-Poly1305", "AES-128", "AES-256", "ARIA-128", "ARIA-256",
	"Camellia-128", "Camellia-256", "3DES", "DES-40", "DES", "RC4", "SEED",
	"IDEA", "NULL-cipher",
}

// suiteModes are the cipher modes a suite can name.
var suiteModes = []string{"GCM", "CCM-8", "CCM", "CBC"}

// suiteHashes gives, for each hash primitive a suite can name, the
// hash's own name ("SHA-256" for HMAC-SHA-1 is not right, so it is
// listed in full).
var suiteHashes = map[string]string{
	"SHA-256":    "SHA-256",
	"SHA-384":    "SHA-384",
	"HMAC-SHA-1": "SHA-1",
	"HMAC-MD5":   "MD5",
}

// addSuiteAlgorithms adds the algorithm components of one cipher suite
// (see the top of this file) and returns their bom-refs. name is the
// suite's name; primitives are what the scanner found in it.
func (b *builder) addSuiteAlgorithms(name string, primitives []string) []string {
	refs := []string{}

	// The cipher and its mode.
	cipher, mode := "", ""
	for _, c := range suiteCiphers {
		if contains(primitives, c) {
			cipher = c
			break
		}
	}
	for _, m := range suiteModes {
		if contains(primitives, m) {
			mode = m
			break
		}
	}
	if cipher != "" {
		cipherName := cipher
		cipherPrimitives := []string{cipher}
		if mode != "" {
			cipherName += "-" + mode
			cipherPrimitives = append(cipherPrimitives, mode)
		}
		refs = append(refs, b.addAlgorithm(algorithm{
			ref: "algorithm:tls-cipher:" + cipherName, name: cipherName,
			role: roleEncryption, primitives: cipherPrimitives,
		}))
	}

	// The MAC, or the key derivation for authenticated encryption.
	authenticatedEncryption := mode == "GCM" || mode == "CCM" || mode == "CCM-8" || cipher == "ChaCha20-Poly1305"
	for primitive, hash := range suiteHashes {
		if !contains(primitives, primitive) {
			continue
		}
		switch {
		case !authenticatedEncryption:
			refs = append(refs, b.addAlgorithm(algorithm{
				ref: "algorithm:tls-mac:HMAC-" + hash, name: "HMAC-" + hash,
				role: roleMAC, primitives: []string{primitive},
			}))
		case isTLS13Suite(name):
			refs = append(refs, b.addAlgorithm(algorithm{
				ref: "algorithm:tls-kdf:HKDF-" + hash, name: "HKDF-" + hash,
				role: roleKDF, primitives: []string{primitive},
			}))
		default:
			refs = append(refs, b.addAlgorithm(algorithm{
				ref: "algorithm:tls-kdf:TLS-PRF-" + hash, name: "TLS-PRF-" + hash,
				role: roleKDF, primitives: []string{primitive},
			}))
		}
	}

	// RSA key transport: the client encrypts the secret with the
	// server's RSA key. The same component as the scan's key exchange.
	if contains(primitives, "RSA-key-transport") {
		refs = append(refs, b.addAlgorithm(algorithm{
			name: "RSA key transport", role: roleKeyTransport, primitives: []string{"RSA-key-transport"},
		}))
	}
	return refs
}

// isTLS13Suite says whether a suite belongs to TLS 1.3, whose names have
// no "_WITH_" (TLS_AES_128_GCM_SHA256).
func isTLS13Suite(name string) bool {
	return !strings.Contains(name, "_WITH_")
}
