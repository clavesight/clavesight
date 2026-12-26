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
//   - for the others before TLS 1.3, the hash that their version derives the
//     keys with: "TLS-PRF-MD5-SHA-1" in TLS 1.0 and 1.1;
//   - for RSA key transport suites, "RSA key transport".
//
// The key exchange groups and signature schemes have no components here, as
// the protocol component already points at theirs. Their names are given
// (addNegotiated).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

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
// version is the TLS version it is used in, which decides how the keys are derived.
func (b *builder) addSuiteAlgorithms(name, version string, primitives []string) []string {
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
	derived := false // the name says which hash derives the keys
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
			derived = true
		}
	}
	if hashes := impliedPRF(name, version); len(hashes) > 0 && !derived {
		prf := "TLS-PRF-" + strings.Join(hashes, "-")
		refs = append(refs, b.addAlgorithm(algorithm{ref: "algorithm:tls-kdf:" + prf, name: prf, role: roleKDF, primitives: hashes}))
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

// impliedPRF gives the hashes that derive the keys of a suite whose name does not say: MD5 and
// SHA-1 together in TLS 1.0, TLS 1.1 and DTLS 1.0 (RFC 2246, section 5), and SHA-256 in
// TLS 1.2 (RFC 5246, section 5), but for the CBC suites with SHA-384 (RFC 5289). It gives none
// for TLS 1.3 and for versions that it does not know.
func impliedPRF(suite, version string) []string {
	switch {
	case isTLS13Suite(suite):
		return nil
	case strings.HasSuffix(version, "TLS 1.0"), strings.HasSuffix(version, "TLS 1.1"):
		return []string{"MD5", "SHA-1"}
	case strings.HasSuffix(version, "TLS 1.2") && strings.HasSuffix(suite, "_SHA384"):
		return []string{"SHA-384"}
	case strings.HasSuffix(version, "TLS 1.2"):
		return []string{"SHA-256"}
	}
	return nil
}

// addNegotiated names the groups and signature schemes that can go with a suite. These are
// the ones that its TLS version has, as far as the suite leaves the choice open: a TLS 1.3
// suite says nothing of either, and an older one says which kind of each it needs.
func (s *CipherSuite) addNegotiated(groups []tlsreport.GroupReport, schemes []tlsreport.SchemeReport) {
	if isTLS13Suite(s.Name) || strings.Contains(s.Name, "_ECDHE_") || strings.Contains(s.Name, "_ECDH_anon_") {
		for _, group := range groups {
			s.TLSGroups = append(s.TLSGroups, registeredName(group.Name))
		}
	}
	for _, scheme := range schemes {
		if signsFor(s.Name, scheme.Primitives) {
			s.TLSSignatureSchemes = append(s.TLSSignatureSchemes, registeredName(scheme.Name))
		}
	}
}

// signsFor says whether a server can sign with a scheme made of these primitives when it uses
// the suite. The "ECDSA" suites stand for the Edwards curves too (RFC 8422).
func signsFor(suite string, scheme []string) bool {
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return slices.Contains(scheme, name) })
	}
	switch {
	case isTLS13Suite(suite):
		return true
	case strings.Contains(suite, "_ECDSA_"):
		return has("ECDSA", "Ed25519", "Ed448")
	case strings.Contains(suite, "DHE_RSA_"):
		return has("RSA")
	case strings.Contains(suite, "DHE_DSS_"):
		return has("DSA")
	}
	return false // nothing is signed
}

// registeredName is the name of a group or scheme without what Clavesight adds to it:
// "secp256r1 (P-256)", "ecdsa_sha1 (legacy)".
func registeredName(name string) string {
	name, _, _ = strings.Cut(name, " (")
	return name
}

// isTLS13Suite says whether a suite belongs to TLS 1.3, whose names have
// no "_WITH_" (TLS_AES_128_GCM_SHA256).
func isTLS13Suite(name string) bool {
	return !strings.Contains(name, "_WITH_")
}
