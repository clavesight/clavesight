package ikescan

// This file is the "dictionary" of IKEv2 algorithms the scanner tests.
//
// IKEv2 negotiates four kinds of algorithm ("transform types"):
//
//	1 encryption      protects the IKE messages
//	2 PRF             derives keys ("pseudo-random function")
//	3 integrity       detects tampering (not needed with AEAD encryption,
//	                  which has it built in)
//	4 key exchange    agrees the shared secret: Diffie-Hellman groups
//
// plus, since RFC 9370, "additional key exchanges" (types 6 to 12), which is
// how post-quantum ML-KEM is added alongside a classic group.
//
// Every algorithm is identified by a number from the IANA registry:
// https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml
//
// Each entry also lists its building blocks ("primitives"), such as
// "AES-256" and "GCM". The security policy classifies those building
// blocks (see the policy package); nothing here decides what is or is not
// compliant.

import "fmt"

// Transform types.
const (
	transformEncryption  = 1
	transformPRF         = 2
	transformIntegrity   = 3
	transformKeyExchange = 4
	transformAdditional1 = 6 // first "additional key exchange" (RFC 9370)
)

// algorithm describes one algorithm we test.
type algorithm struct {
	ID uint16
	// KeyBits is the key length to ask for, for algorithms that take one
	// (AES, Camellia and so on); zero for the others.
	KeyBits uint16
	Name    string
	// Primitives are the building blocks the algorithm is made of.
	Primitives []string
	// AEAD is true for encryption with integrity built in (GCM, CCM,
	// ChaCha20-Poly1305). These must be offered without a separate
	// integrity algorithm.
	AEAD bool
	// KeyExchangeBytes is the size of a key exchange group's public
	// value, so that we can send correctly sized key exchange data.
	KeyExchangeBytes int
}

// p is shorthand for writing a list of primitives in the tables below.
func p(primitives ...string) []string { return primitives }

// encryptionAlgorithms are the IKE encryption algorithms we test, best
// first, as a careful client would offer them: authenticated encryption
// (GCM, ChaCha20, CCM) before CBC and counter mode, the obsolete ciphers
// last, and within each the longest key first (256, 192, 128 bits; the
// user's choice, 2026-12-13: strength order, as the SSH order has it). A
// server that follows the client's order therefore shows what such a
// client is given, and the findings follow this order (BestFirst).
var encryptionAlgorithms = []algorithm{
	{ID: 20, KeyBits: 256, Name: "AES-GCM-16 (256-bit key)", Primitives: p("AES-256", "GCM"), AEAD: true},
	{ID: 20, KeyBits: 192, Name: "AES-GCM-16 (192-bit key)", Primitives: p("AES-192", "GCM"), AEAD: true},
	{ID: 20, KeyBits: 128, Name: "AES-GCM-16 (128-bit key)", Primitives: p("AES-128", "GCM"), AEAD: true},
	{ID: 28, Name: "ChaCha20-Poly1305", Primitives: p("ChaCha20-Poly1305"), AEAD: true},
	{ID: 19, KeyBits: 256, Name: "AES-GCM-12 (256-bit key)", Primitives: p("AES-256", "GCM-12"), AEAD: true},
	{ID: 19, KeyBits: 192, Name: "AES-GCM-12 (192-bit key)", Primitives: p("AES-192", "GCM-12"), AEAD: true},
	{ID: 19, KeyBits: 128, Name: "AES-GCM-12 (128-bit key)", Primitives: p("AES-128", "GCM-12"), AEAD: true},
	{ID: 18, KeyBits: 256, Name: "AES-GCM-8 (256-bit key)", Primitives: p("AES-256", "GCM-8"), AEAD: true},
	{ID: 18, KeyBits: 192, Name: "AES-GCM-8 (192-bit key)", Primitives: p("AES-192", "GCM-8"), AEAD: true},
	{ID: 18, KeyBits: 128, Name: "AES-GCM-8 (128-bit key)", Primitives: p("AES-128", "GCM-8"), AEAD: true},
	{ID: 16, KeyBits: 256, Name: "AES-CCM-16 (256-bit key)", Primitives: p("AES-256", "CCM"), AEAD: true},
	{ID: 16, KeyBits: 192, Name: "AES-CCM-16 (192-bit key)", Primitives: p("AES-192", "CCM"), AEAD: true},
	{ID: 16, KeyBits: 128, Name: "AES-CCM-16 (128-bit key)", Primitives: p("AES-128", "CCM"), AEAD: true},
	{ID: 15, KeyBits: 256, Name: "AES-CCM-12 (256-bit key)", Primitives: p("AES-256", "CCM-12"), AEAD: true},
	{ID: 15, KeyBits: 192, Name: "AES-CCM-12 (192-bit key)", Primitives: p("AES-192", "CCM-12"), AEAD: true},
	{ID: 15, KeyBits: 128, Name: "AES-CCM-12 (128-bit key)", Primitives: p("AES-128", "CCM-12"), AEAD: true},
	{ID: 14, KeyBits: 256, Name: "AES-CCM-8 (256-bit key)", Primitives: p("AES-256", "CCM-8"), AEAD: true},
	{ID: 14, KeyBits: 192, Name: "AES-CCM-8 (192-bit key)", Primitives: p("AES-192", "CCM-8"), AEAD: true},
	{ID: 14, KeyBits: 128, Name: "AES-CCM-8 (128-bit key)", Primitives: p("AES-128", "CCM-8"), AEAD: true},
	// Camellia in CCM mode (RFC 5529): 27, 26 and 25 have a 16, 12 and
	// 8-byte integrity check. strongSwan clients offer these by default.
	{ID: 27, KeyBits: 256, Name: "Camellia-CCM-16 (256-bit key)", Primitives: p("Camellia-256", "CCM"), AEAD: true},
	{ID: 27, KeyBits: 192, Name: "Camellia-CCM-16 (192-bit key)", Primitives: p("Camellia-192", "CCM"), AEAD: true},
	{ID: 27, KeyBits: 128, Name: "Camellia-CCM-16 (128-bit key)", Primitives: p("Camellia-128", "CCM"), AEAD: true},
	{ID: 26, KeyBits: 256, Name: "Camellia-CCM-12 (256-bit key)", Primitives: p("Camellia-256", "CCM-12"), AEAD: true},
	{ID: 26, KeyBits: 192, Name: "Camellia-CCM-12 (192-bit key)", Primitives: p("Camellia-192", "CCM-12"), AEAD: true},
	{ID: 26, KeyBits: 128, Name: "Camellia-CCM-12 (128-bit key)", Primitives: p("Camellia-128", "CCM-12"), AEAD: true},
	{ID: 25, KeyBits: 256, Name: "Camellia-CCM-8 (256-bit key)", Primitives: p("Camellia-256", "CCM-8"), AEAD: true},
	{ID: 25, KeyBits: 192, Name: "Camellia-CCM-8 (192-bit key)", Primitives: p("Camellia-192", "CCM-8"), AEAD: true},
	{ID: 25, KeyBits: 128, Name: "Camellia-CCM-8 (128-bit key)", Primitives: p("Camellia-128", "CCM-8"), AEAD: true},
	{ID: 12, KeyBits: 256, Name: "AES-CBC (256-bit key)", Primitives: p("AES-256", "CBC")},
	{ID: 12, KeyBits: 192, Name: "AES-CBC (192-bit key)", Primitives: p("AES-192", "CBC")},
	{ID: 12, KeyBits: 128, Name: "AES-CBC (128-bit key)", Primitives: p("AES-128", "CBC")},
	{ID: 23, KeyBits: 256, Name: "Camellia-CBC (256-bit key)", Primitives: p("Camellia-256", "CBC")},
	{ID: 23, KeyBits: 192, Name: "Camellia-CBC (192-bit key)", Primitives: p("Camellia-192", "CBC")},
	{ID: 23, KeyBits: 128, Name: "Camellia-CBC (128-bit key)", Primitives: p("Camellia-128", "CBC")},
	// Counter mode (RFC 5930 for AES, RFC 5529 for Camellia): strongSwan
	// clients offer these by default.
	{ID: 13, KeyBits: 256, Name: "AES-CTR (256-bit key)", Primitives: p("AES-256", "CTR")},
	{ID: 13, KeyBits: 192, Name: "AES-CTR (192-bit key)", Primitives: p("AES-192", "CTR")},
	{ID: 13, KeyBits: 128, Name: "AES-CTR (128-bit key)", Primitives: p("AES-128", "CTR")},
	{ID: 24, KeyBits: 256, Name: "Camellia-CTR (256-bit key)", Primitives: p("Camellia-256", "CTR")},
	{ID: 24, KeyBits: 192, Name: "Camellia-CTR (192-bit key)", Primitives: p("Camellia-192", "CTR")},
	{ID: 24, KeyBits: 128, Name: "Camellia-CTR (128-bit key)", Primitives: p("Camellia-128", "CTR")},
	{ID: 3, Name: "3DES", Primitives: p("3DES")},
	{ID: 2, Name: "DES", Primitives: p("DES")},
	{ID: 7, KeyBits: 128, Name: "Blowfish", Primitives: p("Blowfish")},
	{ID: 6, KeyBits: 128, Name: "CAST-128", Primitives: p("CAST-128")},
	{ID: 5, Name: "IDEA", Primitives: p("IDEA")},
}

// prfAlgorithms are the pseudo-random functions we test.
var prfAlgorithms = []algorithm{
	{ID: 7, Name: "HMAC-SHA2-512", Primitives: p("HMAC-SHA-512")},
	{ID: 6, Name: "HMAC-SHA2-384", Primitives: p("HMAC-SHA-384")},
	{ID: 5, Name: "HMAC-SHA2-256", Primitives: p("HMAC-SHA-256")},
	{ID: 8, Name: "AES128-CMAC", Primitives: p("AES-CMAC")},
	{ID: 4, Name: "AES128-XCBC", Primitives: p("AES-XCBC")},
	{ID: 2, Name: "HMAC-SHA1", Primitives: p("HMAC-SHA-1")},
	{ID: 1, Name: "HMAC-MD5", Primitives: p("HMAC-MD5")},
	{ID: 3, Name: "HMAC-Tiger", Primitives: p("HMAC-Tiger")},
}

// integrityAlgorithms are the integrity algorithms we test. They are only
// used with non-AEAD encryption such as AES-CBC.
var integrityAlgorithms = []algorithm{
	{ID: 14, Name: "HMAC-SHA2-512-256", Primitives: p("HMAC-SHA-512")},
	{ID: 13, Name: "HMAC-SHA2-384-192", Primitives: p("HMAC-SHA-384")},
	{ID: 12, Name: "HMAC-SHA2-256-128", Primitives: p("HMAC-SHA-256")},
	{ID: 8, Name: "AES-CMAC-96", Primitives: p("AES-CMAC")},
	{ID: 5, Name: "AES-XCBC-96", Primitives: p("AES-XCBC")},
	{ID: 2, Name: "HMAC-SHA1-96", Primitives: p("HMAC-SHA-1")},
	{ID: 7, Name: "HMAC-SHA1-160", Primitives: p("HMAC-SHA-1")},
	{ID: 1, Name: "HMAC-MD5-96", Primitives: p("HMAC-MD5")},
	{ID: 6, Name: "HMAC-MD5-128", Primitives: p("HMAC-MD5")},
	{ID: 3, Name: "DES-MAC", Primitives: p("DES-MAC")},
	{ID: 4, Name: "KPDK-MD5", Primitives: p("KPDK-MD5")},
}

// keyExchangeGroups are the Diffie-Hellman groups we test, roughly best
// first. The scanner uses the first accepted one as the base for its other
// tests.
var keyExchangeGroups = []algorithm{
	{ID: 31, Name: "Curve25519", Primitives: p("X25519"), KeyExchangeBytes: 32},
	{ID: 32, Name: "Curve448", Primitives: p("X448"), KeyExchangeBytes: 56},
	{ID: 19, Name: "ECP-256 (NIST P-256)", Primitives: p("P-256"), KeyExchangeBytes: 64},
	{ID: 20, Name: "ECP-384 (NIST P-384)", Primitives: p("P-384"), KeyExchangeBytes: 96},
	{ID: 21, Name: "ECP-521 (NIST P-521)", Primitives: p("P-521"), KeyExchangeBytes: 132},
	{ID: 28, Name: "Brainpool P-256", Primitives: p("brainpoolP256r1"), KeyExchangeBytes: 64},
	{ID: 29, Name: "Brainpool P-384", Primitives: p("brainpoolP384r1"), KeyExchangeBytes: 96},
	{ID: 30, Name: "Brainpool P-512", Primitives: p("brainpoolP512r1"), KeyExchangeBytes: 128},
	{ID: 18, Name: "MODP-8192", Primitives: p("FFDH-8192"), KeyExchangeBytes: 1024},
	{ID: 17, Name: "MODP-6144", Primitives: p("FFDH-6144"), KeyExchangeBytes: 768},
	{ID: 16, Name: "MODP-4096", Primitives: p("FFDH-4096"), KeyExchangeBytes: 512},
	{ID: 15, Name: "MODP-3072", Primitives: p("FFDH-3072"), KeyExchangeBytes: 384},
	{ID: 14, Name: "MODP-2048", Primitives: p("FFDH-2048"), KeyExchangeBytes: 256},
	{ID: 24, Name: "MODP-2048 with 256-bit subgroup", Primitives: p("FFDH-2048-subgroup"), KeyExchangeBytes: 256},
	{ID: 23, Name: "MODP-2048 with 224-bit subgroup", Primitives: p("FFDH-2048-subgroup"), KeyExchangeBytes: 256},
	{ID: 22, Name: "MODP-1024 with 160-bit subgroup", Primitives: p("FFDH-1024-subgroup"), KeyExchangeBytes: 128},
	{ID: 27, Name: "Brainpool P-224", Primitives: p("brainpoolP224r1"), KeyExchangeBytes: 56},
	{ID: 26, Name: "ECP-224", Primitives: p("P-224"), KeyExchangeBytes: 56},
	{ID: 25, Name: "ECP-192", Primitives: p("P-192"), KeyExchangeBytes: 48},
	{ID: 5, Name: "MODP-1536", Primitives: p("FFDH-1536"), KeyExchangeBytes: 192},
	{ID: 2, Name: "MODP-1024", Primitives: p("FFDH-1024"), KeyExchangeBytes: 128},
	{ID: 1, Name: "MODP-768", Primitives: p("FFDH-768"), KeyExchangeBytes: 96},
}

// postQuantumKeyExchanges are tested as "additional key exchanges" (RFC
// 9370) on top of a classic group, which is how IKEv2 adds ML-KEM. The
// numbers are the IANA assignments for ML-KEM in IKEv2.
var postQuantumKeyExchanges = []algorithm{
	{ID: 37, Name: "ML-KEM-1024", Primitives: p("ML-KEM-1024")},
	{ID: 36, Name: "ML-KEM-768", Primitives: p("ML-KEM-768")},
	{ID: 35, Name: "ML-KEM-512", Primitives: p("ML-KEM-512")},
}

// signatureHashes are the hash algorithms a server can list for signature
// authentication (RFC 7427, the SIGNATURE_HASH_ALGORITHMS notification).
var signatureHashes = []algorithm{
	{ID: 1, Name: "SHA-1", Primitives: p("SHA-1")},
	{ID: 2, Name: "SHA2-256", Primitives: p("SHA-256")},
	{ID: 3, Name: "SHA2-384", Primitives: p("SHA-384")},
	{ID: 4, Name: "SHA2-512", Primitives: p("SHA-512")},
	{ID: 5, Name: "Identity (used with Ed25519/Ed448)", Primitives: p("EdDSA-identity-hash")},
}

// IKEv1Primitives are the building blocks reported when the server still
// speaks the deprecated IKEv1.
var IKEv1Primitives = []string{"IKEv1"}

// findAlgorithm looks an algorithm up by number (and key length, for those
// that have one). The second result is false if we do not know it.
func findAlgorithm(list []algorithm, id uint16, keyBits uint16) (algorithm, bool) {
	for _, a := range list {
		if a.ID == id && a.KeyBits == keyBits {
			return a, true
		}
	}
	return algorithm{}, false
}

// DescribeKeyExchange names an IKEv2 key exchange (a Diffie-Hellman group
// or ML-KEM) by its IANA number, with its primitives, as a scan reports it.
// The host scan uses it for key exchanges named in VPN settings files. An
// unknown number gives "unknown (ID n)" and no primitives.
func DescribeKeyExchange(id int) AlgorithmReport {
	all := append(append([]algorithm{}, keyExchangeGroups...), postQuantumKeyExchanges...)
	if a, found := findAlgorithm(all, uint16(id), 0); found {
		return describe(a)
	}
	return AlgorithmReport{Name: fmt.Sprintf("unknown (ID %d)", id), ID: id}
}

// keyExchangeSize returns the public value size for a group, or 0 if the
// group is not one we know.
func keyExchangeSize(group uint16) int {
	a, found := findAlgorithm(keyExchangeGroups, group, 0)
	if !found {
		return 0
	}
	return a.KeyExchangeBytes
}

// transformsOf turns a list of algorithms into transforms of one type.
func transformsOf(transformType byte, list []algorithm) []transform {
	result := []transform{}
	for _, a := range list {
		result = append(result, transform{Type: transformType, ID: a.ID, KeyBits: a.KeyBits})
	}
	return result
}

// aeadOnly and nonAEADOnly split the encryption algorithms into the two
// kinds, which must go in separate proposals.
func aeadOnly(list []algorithm) []algorithm {
	result := []algorithm{}
	for _, a := range list {
		if a.AEAD {
			result = append(result, a)
		}
	}
	return result
}

func nonAEADOnly(list []algorithm) []algorithm {
	result := []algorithm{}
	for _, a := range list {
		if !a.AEAD {
			result = append(result, a)
		}
	}
	return result
}

// AllPrimitives lists every building block in the tables above. The tests
// use it to check the built-in policy covers them all.
func AllPrimitives() []string {
	all := append([]string{}, IKEv1Primitives...)
	for _, list := range [][]algorithm{encryptionAlgorithms, prfAlgorithms, integrityAlgorithms, keyExchangeGroups, postQuantumKeyExchanges, signatureHashes} {
		for _, a := range list {
			all = append(all, a.Primitives...)
		}
	}
	return all
}

// AllAlgorithmNames lists the names of the algorithms the tables above know.
// A policy file's "algorithms" rules are matched against them, so the policy
// package uses the list to catch a misspelt one.
func AllAlgorithmNames() []string {
	names := []string{}
	for _, list := range [][]algorithm{encryptionAlgorithms, prfAlgorithms, integrityAlgorithms, keyExchangeGroups, postQuantumKeyExchanges, signatureHashes} {
		for _, a := range list {
			names = append(names, a.Name)
		}
	}
	return names
}

// BestFirst lists the names of the algorithms the tables above know, best
// first within each kind (encryption, PRF, integrity, key exchange,
// signature hash). The reports use it to put their findings in a fixed
// order, so that they do not depend on the order a client or server sent.
// The tables are already best first, except the signature hashes, which
// are in number order there.
func BestFirst() []string {
	names := []string{}
	for _, list := range [][]algorithm{encryptionAlgorithms, prfAlgorithms, integrityAlgorithms, postQuantumKeyExchanges, keyExchangeGroups} {
		for _, a := range list {
			names = append(names, a.Name)
		}
	}
	return append(names, "SHA2-512", "SHA2-384", "SHA2-256", "Identity (used with Ed25519/Ed448)", "SHA-1")
}
