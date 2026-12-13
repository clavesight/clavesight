package policy

// Other names for the primitives, so a policy file may use the name it is
// used to ("secp256r1", "ffdhe2048", "TDES") and still have the rule apply.
//
// Names are compared loosely (see looseName: no capitals, hyphens,
// underscores, dots or spaces), so the table is written in that form: the
// key "secp256r1" also covers "SECP256R1" and "secp256-r1". The value is
// the name clavesight reports and shows. A rule under an alias is stored
// under that name (spellPrimitivesProperly), so two names for one primitive
// in the same section are an error, as with two spellings of one name.
//
// Only names that mean exactly the same thing are here. "Kyber768" and
// "Dilithium3" are NOT: they are the pre-standard versions of ML-KEM-768 and
// ML-DSA-65, which differ from the final standard, so a rule for one must
// not silently become a rule for the other. They get a hint instead
// (preStandardHint).
//
// A test checks that every value is a name clavesight reports and no key is
// the loose form of one (a canonical name needs no alias).

import "strings"

// primitiveAliases maps the loose form of another name to the reported one.
var primitiveAliases = buildAliases()

func buildAliases() map[string]string {
	aliases := map[string]string{
		// Elliptic curves: the SEC, ANSI/OpenSSL and OpenSSH (nistp256) names.
		"secp192r1": "P-192", "prime192v1": "P-192", "nistp192": "P-192",
		"secp224r1": "P-224", "nistp224": "P-224",
		"secp256r1": "P-256", "prime256v1": "P-256", "nistp256": "P-256",
		"secp384r1": "P-384", "nistp384": "P-384",
		"secp521r1": "P-521", "nistp521": "P-521",
		"curve25519": "X25519", "curve448": "X448",

		// Hashes and the HMACs of SSH's names.
		"sha2224": "SHA-224", "sha2256": "SHA-256", "sha2384": "SHA-384", "sha2512": "SHA-512",
		"hmacsha2256": "HMAC-SHA-256", "hmacsha2384": "HMAC-SHA-384", "hmacsha2512": "HMAC-SHA-512",

		// Ciphers.
		"tdes": "3DES", "desede3": "3DES", "3desede": "3DES", "tripledes": "3DES",
		"chacha20": "ChaCha20-Poly1305",
		"arcfour":  "RC4", // SSH's name
		"cast5":    "CAST-128",

		// Signature schemes.
		"rsassapss":      "RSA-PSS",
		"rsassapkcs1v15": "PKCS1-v1.5", // RSASSA-PKCS1-v1_5
		"pkcs1":          "PKCS1-v1.5",

		// Protocol versions as OpenSSL and others write them.
		"sslv2": "SSL-2.0", "sslv3": "SSL-3.0", "ssl3": "SSL-3.0",
		"tlsv1": "TLS-1.0", "tlsv10": "TLS-1.0", "tlsv11": "TLS-1.1", "tlsv12": "TLS-1.2", "tlsv13": "TLS-1.3",
	}
	// Diffie-Hellman groups: RFC 7919's "ffdhe2048", RFC 3526's "modp2048"
	// and the plain "dh2048" all mean the group of that size.
	for _, size := range []string{"768", "1024", "1536", "2048", "3072", "4096", "6144", "8192"} {
		for _, prefix := range []string{"ffdhe", "modp", "dh"} {
			aliases[prefix+size] = "FFDH-" + size
		}
	}
	return aliases
}

// preStandardNames are the draft names that look like a final one but are
// not the same: they get a hint when a policy file uses one.
var preStandardNames = map[string]string{
	"kyber512": "ML-KEM-512", "kyber768": "ML-KEM-768", "kyber1024": "ML-KEM-1024",
	"dilithium2": "ML-DSA-44", "dilithium3": "ML-DSA-65", "dilithium5": "ML-DSA-87",
}

// preStandardHint explains why a pre-standard name is not accepted for the
// final one, or returns "".
func preStandardHint(name string) string {
	if strings.HasPrefix(looseName(name), "sphincs") {
		return "SPHINCS+ is the pre-standard version of SLH-DSA, which differs from the final standard: " +
			"use the SLH-DSA names (SLH-DSA-SHA2-128s and so on)"
	}
	final, found := preStandardNames[looseName(name)]
	if !found {
		return ""
	}
	hint := "Kyber and Dilithium are the pre-standard versions, which differ from the final standard: use " + final + " for the standard"
	if strings.HasPrefix(final, "ML-KEM") {
		hint += ", or Kyber-draft for the draft"
	}
	return hint
}
