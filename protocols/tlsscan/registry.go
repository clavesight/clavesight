package tlsscan

// This file holds the "dictionary" of TLS numbers the scanner knows about.
//
// On the wire, TLS never says "TLS 1.2" or "X25519" in words. Everything is
// a number: protocol versions, cipher suites, key exchange groups and
// signature schemes. The official list of these numbers is kept by IANA:
// https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
//
// The tables below are the numbers we offer to the server and the names we
// use when reporting them. To scan for something new, add a line to the
// right table.

import (
	"fmt"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Protocol versions
// ---------------------------------------------------------------------------

// TLS protocol version numbers, as they appear in TLS messages.
const (
	versionSSL30 uint16 = 0x0300 // only seen from old clients (listening mode)
	versionTLS10 uint16 = 0x0301
	versionTLS11 uint16 = 0x0302
	versionTLS12 uint16 = 0x0303
	versionTLS13 uint16 = 0x0304
)

// allVersions lists the versions we test, oldest first.
var allVersions = []uint16{versionTLS10, versionTLS11, versionTLS12, versionTLS13}

// versionName turns a version number into its everyday name.
func versionName(version uint16) string {
	switch version {
	case versionTLS10:
		return "TLS 1.0"
	case versionTLS11:
		return "TLS 1.1"
	case versionTLS12:
		return "TLS 1.2"
	case versionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("unknown version 0x%04X", version)
}

// ---------------------------------------------------------------------------
// Cipher suites (TLS 1.0 to 1.2)
// ---------------------------------------------------------------------------

// Up to TLS 1.2, a cipher suite names four things at once:
//
//	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
//	    ^^^^^ ^^^      ^^^^^^^^^^^ ^^^^^^
//	    |     |        |           hash
//	    |     |        symmetric encryption
//	    |     authentication (the kind of key in the server's certificate)
//	    key exchange (how the two sides agree a secret)
//
// The first two parts are the asymmetric (public key) parts this tool is
// interested in, so each entry records them separately.
//
// Key exchange values used below:
//
//	"RSA"        - the client encrypts a secret with the server's RSA key
//	               (no forward secrecy)
//	"RSA_EXPORT" - the same with a deliberately weakened key (1990s export rules)
//	"DHE"        - ephemeral finite-field Diffie-Hellman
//	"DHE_EXPORT" - DHE with a deliberately weakened group
//	"ECDHE"      - ephemeral elliptic-curve Diffie-Hellman
//	"ECDH"       - static elliptic-curve Diffie-Hellman, using the
//	               certificate's key (no forward secrecy)
//
// Authentication "none" means an anonymous suite: the server proves
// nothing about who it is.
type cipherSuiteInfo struct {
	ID             uint16
	Name           string
	KeyExchange    string
	Authentication string
}

// offerRank says how early a careful client would offer a TLS 1.0 to 1.2
// suite: the lower the number, the earlier. In order of importance:
//
//  1. suites that are weak whatever the key exchange (RC4, 3DES, DES, export,
//     NULL, anonymous, MD5) come last;
//  2. authenticated encryption (GCM, ChaCha20, CCM), then CBC with SHA-2, then
//     CBC with SHA-1;
//  3. forward secrecy: ECDHE, then DHE, then the rest (key transport);
//  4. AES-256 and ChaCha20 before AES-128 (the built-in policy prefers them).
//
// Suites that rank the same keep the order they have in the list below.
func offerRank(suite cipherSuiteInfo) int {
	name := suite.Name
	weak := 0
	for _, word := range []string{"NULL", "anon", "EXPORT", "RC4", "RC2", "3DES", "_DES_", "IDEA", "MD5"} {
		if strings.Contains(name, word) {
			weak = 1
		}
	}
	cipher := 2 // CBC with SHA-1
	switch {
	case strings.Contains(name, "GCM") || strings.Contains(name, "CHACHA20") || strings.Contains(name, "CCM"):
		cipher = 0
	case strings.Contains(name, "CBC_SHA256") || strings.Contains(name, "CBC_SHA384"):
		cipher = 1
	}
	smaller := 0
	if strings.Contains(name, "128") {
		smaller = 1
	}
	exchange := 2
	switch suite.KeyExchange {
	case "ECDHE":
		exchange = 0
	case "DHE":
		exchange = 1
	}
	return weak*1000 + cipher*100 + exchange*10 + smaller
}

// The suites are offered best first (see offerRank), so that a server that
// follows the client's order shows what a careful client is given.
func init() {
	sort.SliceStable(legacyCipherSuites, func(i, j int) bool {
		return offerRank(legacyCipherSuites[i]) < offerRank(legacyCipherSuites[j])
	})
}

// legacyCipherSuites are the TLS 1.0 to 1.2 suites we test for. The list
// includes old and weak suites on purpose: finding them is part of the job.
// They are offered best first (see offerRank).
var legacyCipherSuites = []cipherSuiteInfo{
	// Ephemeral elliptic-curve Diffie-Hellman, ECDSA certificate.
	{0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE", "ECDSA"},
	{0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE", "ECDSA"},
	{0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", "ECDSA"},
	{0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE", "ECDSA"},
	{0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE", "ECDSA"},
	{0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE", "ECDSA"},
	{0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE", "ECDSA"},
	{0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE", "ECDSA"},
	{0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE", "ECDSA"},
	{0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "ECDHE", "ECDSA"},
	{0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "ECDHE", "ECDSA"},
	{0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", "ECDHE", "ECDSA"},

	// Ephemeral elliptic-curve Diffie-Hellman, RSA certificate.
	{0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE", "RSA"},
	{0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE", "RSA"},
	{0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE", "RSA"},
	{0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE", "RSA"},
	{0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE", "RSA"},
	{0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE", "RSA"},
	{0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE", "RSA"},
	{0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE", "RSA"},
	{0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE", "RSA"},
	{0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA", "ECDHE", "RSA"},

	// Ephemeral elliptic-curve Diffie-Hellman with ARIA or Camellia.
	{0xC05C, "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", "ECDHE", "ECDSA"},
	{0xC05D, "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", "ECDHE", "ECDSA"},
	{0xC072, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE", "ECDSA"},
	{0xC073, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE", "ECDSA"},
	{0xC060, "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "ECDHE", "RSA"},
	{0xC061, "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "ECDHE", "RSA"},
	{0xC076, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE", "RSA"},
	{0xC077, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE", "RSA"},

	// Ephemeral finite-field Diffie-Hellman, RSA certificate.
	{0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE", "RSA"},
	{0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE", "RSA"},
	{0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE", "RSA"},
	{0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM", "DHE", "RSA"},
	{0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM", "DHE", "RSA"},
	{0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE", "RSA"},
	{0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE", "RSA"},
	{0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE", "RSA"},
	{0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE", "RSA"},
	{0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", "DHE", "RSA"},
	{0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", "DHE", "RSA"},
	{0xC052, "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", "DHE", "RSA"},
	{0xC053, "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", "DHE", "RSA"},
	{0x00BE, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "DHE", "RSA"},
	{0x00C4, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", "DHE", "RSA"},
	{0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "DHE", "RSA"},
	{0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", "DHE", "RSA"},
	{0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "DHE_EXPORT", "RSA"},

	// Ephemeral finite-field Diffie-Hellman, DSA certificate.
	{0x00A2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "DHE", "DSA"},
	{0x00A3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", "DHE", "DSA"},
	{0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "DHE", "DSA"},
	{0x006A, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "DHE", "DSA"},
	{0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "DHE", "DSA"},
	{0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "DHE", "DSA"},
	{0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "DHE", "DSA"},

	// RSA key transport: no forward secrecy.
	{0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", "RSA", "RSA"},
	{0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", "RSA", "RSA"},
	{0xC09C, "TLS_RSA_WITH_AES_128_CCM", "RSA", "RSA"},
	{0xC09D, "TLS_RSA_WITH_AES_256_CCM", "RSA", "RSA"},
	{0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", "RSA", "RSA"},
	{0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", "RSA", "RSA"},
	{0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", "RSA", "RSA"},
	{0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "RSA", "RSA"},
	{0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "RSA", "RSA"},
	{0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "RSA", "RSA"},
	{0xC050, "TLS_RSA_WITH_ARIA_128_GCM_SHA256", "RSA", "RSA"},
	{0xC051, "TLS_RSA_WITH_ARIA_256_GCM_SHA384", "RSA", "RSA"},
	{0x00BA, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", "RSA", "RSA"},
	{0x00C0, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", "RSA", "RSA"},
	{0x0096, "TLS_RSA_WITH_SEED_CBC_SHA", "RSA", "RSA"},
	{0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA", "RSA", "RSA"},
	{0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA", "RSA"},
	{0x0009, "TLS_RSA_WITH_DES_CBC_SHA", "RSA", "RSA"},
	{0x0005, "TLS_RSA_WITH_RC4_128_SHA", "RSA", "RSA"},
	{0x0004, "TLS_RSA_WITH_RC4_128_MD5", "RSA", "RSA"},
	{0x003B, "TLS_RSA_WITH_NULL_SHA256", "RSA", "RSA"},
	{0x0002, "TLS_RSA_WITH_NULL_SHA", "RSA", "RSA"},
	{0x0001, "TLS_RSA_WITH_NULL_MD5", "RSA", "RSA"},
	{0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "RSA_EXPORT", "RSA"},
	{0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "RSA_EXPORT", "RSA"},

	// Static elliptic-curve Diffie-Hellman: no forward secrecy.
	{0xC02D, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "ECDH", "ECDSA"},
	{0xC004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", "ECDH", "ECDSA"},
	{0xC005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", "ECDH", "ECDSA"},
	{0xC031, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "ECDH", "RSA"},
	{0xC00E, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", "ECDH", "RSA"},
	{0xC00F, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", "ECDH", "RSA"},

	// Anonymous: no server authentication at all.
	{0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", "DHE", "none"},
	{0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384", "DHE", "none"},
	{0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA", "DHE", "none"},
	{0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA", "DHE", "none"},
	{0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "ECDHE", "none"},
	{0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "ECDHE", "none"},
}

// pskCipherSuites are the pre-shared key (PSK) suites. A server that uses
// them has no certificate: client and server already share a secret.
//
// They are offered only when scanning DTLS (Scanner.Datagram), where PSK is
// common (CoAP and other IoT protocols). A TLS scan does not offer them, as
// web-style servers rarely accept them and it would cost an extra connection
// per server. They are still known by name for every use, because Windows
// lists them in its settings.
//
// Key exchange "PSK" uses the shared secret alone, so it has no public-key
// cryptography. "ECDHE_PSK" and "DHE_PSK" add a Diffie-Hellman exchange.
var pskCipherSuites = []cipherSuiteInfo{
	// Shared secret only.
	{0xCCAB, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", "PSK", "PSK"},
	{0x00A8, "TLS_PSK_WITH_AES_128_GCM_SHA256", "PSK", "PSK"},
	{0x00A9, "TLS_PSK_WITH_AES_256_GCM_SHA384", "PSK", "PSK"},
	{0xC0A4, "TLS_PSK_WITH_AES_128_CCM", "PSK", "PSK"},
	{0xC0A5, "TLS_PSK_WITH_AES_256_CCM", "PSK", "PSK"},
	{0xC0A8, "TLS_PSK_WITH_AES_128_CCM_8", "PSK", "PSK"},
	{0xC0A9, "TLS_PSK_WITH_AES_256_CCM_8", "PSK", "PSK"},
	{0x00AE, "TLS_PSK_WITH_AES_128_CBC_SHA256", "PSK", "PSK"},
	{0x00AF, "TLS_PSK_WITH_AES_256_CBC_SHA384", "PSK", "PSK"},
	{0x008C, "TLS_PSK_WITH_AES_128_CBC_SHA", "PSK", "PSK"},
	{0x008D, "TLS_PSK_WITH_AES_256_CBC_SHA", "PSK", "PSK"},
	{0x008B, "TLS_PSK_WITH_3DES_EDE_CBC_SHA", "PSK", "PSK"},
	{0x008A, "TLS_PSK_WITH_RC4_128_SHA", "PSK", "PSK"},
	{0x00B0, "TLS_PSK_WITH_NULL_SHA256", "PSK", "PSK"},
	{0x00B1, "TLS_PSK_WITH_NULL_SHA384", "PSK", "PSK"},
	{0x002C, "TLS_PSK_WITH_NULL_SHA", "PSK", "PSK"},

	// Shared secret with an elliptic-curve Diffie-Hellman exchange.
	{0xCCAC, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "ECDHE_PSK", "PSK"},
	{0xD001, "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256", "ECDHE_PSK", "PSK"},
	{0xD002, "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384", "ECDHE_PSK", "PSK"},
	{0xD005, "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256", "ECDHE_PSK", "PSK"},
	{0xD003, "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256", "ECDHE_PSK", "PSK"},
	{0xC037, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "ECDHE_PSK", "PSK"},
	{0xC038, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", "ECDHE_PSK", "PSK"},
	{0xC035, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "ECDHE_PSK", "PSK"},
	{0xC036, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", "ECDHE_PSK", "PSK"},

	// Shared secret with a finite-field Diffie-Hellman exchange.
	{0xCCAD, "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "DHE_PSK", "PSK"},
	{0x00AA, "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "DHE_PSK", "PSK"},
	{0x00AB, "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", "DHE_PSK", "PSK"},
	{0xC0A6, "TLS_DHE_PSK_WITH_AES_128_CCM", "DHE_PSK", "PSK"},
	{0xC0A7, "TLS_DHE_PSK_WITH_AES_256_CCM", "DHE_PSK", "PSK"},
	{0xC0AA, "TLS_DHE_PSK_WITH_AES_128_CCM_8", "DHE_PSK", "PSK"},
	{0xC0AB, "TLS_DHE_PSK_WITH_AES_256_CCM_8", "DHE_PSK", "PSK"},
	{0x0090, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA", "DHE_PSK", "PSK"},
	{0x0091, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA", "DHE_PSK", "PSK"},
}

// findLegacyCipherSuite looks up a suite by number. The second result is
// false if we do not know the suite.
func findLegacyCipherSuite(id uint16) (cipherSuiteInfo, bool) {
	for _, suite := range legacyCipherSuites {
		if suite.ID == id {
			return suite, true
		}
	}
	for _, suite := range pskCipherSuites {
		if suite.ID == id {
			return suite, true
		}
	}
	return cipherSuiteInfo{}, false
}

// In TLS 1.3 a cipher suite covers only the symmetric encryption and the
// hash. Key exchange and authentication are negotiated separately, and the
// report covers them in the "TLS 1.3 groups" and "TLS 1.3 signature schemes"
// lists. The suites are still listed in the report, for completeness, with
// these labels in place of a key exchange and authentication.
const (
	tls13KeyExchangeLabel    = "see TLS 1.3 groups"
	tls13AuthenticationLabel = "see TLS 1.3 signature schemes"
)

// tls13CipherSuites are the five TLS 1.3 suites.
var tls13CipherSuites = []cipherSuiteInfo{
	{0x1302, "TLS_AES_256_GCM_SHA384", tls13KeyExchangeLabel, tls13AuthenticationLabel},
	{0x1303, "TLS_CHACHA20_POLY1305_SHA256", tls13KeyExchangeLabel, tls13AuthenticationLabel},
	{0x1301, "TLS_AES_128_GCM_SHA256", tls13KeyExchangeLabel, tls13AuthenticationLabel},
	{0x1304, "TLS_AES_128_CCM_SHA256", tls13KeyExchangeLabel, tls13AuthenticationLabel},
	{0x1305, "TLS_AES_128_CCM_8_SHA256", tls13KeyExchangeLabel, tls13AuthenticationLabel},
}

// tls13CipherSuiteIDs returns the numbers of the TLS 1.3 suites.
func tls13CipherSuiteIDs() []uint16 {
	ids := []uint16{}
	for _, suite := range tls13CipherSuites {
		ids = append(ids, suite.ID)
	}
	return ids
}

// findTLS13CipherSuite looks up a TLS 1.3 suite by number. The second result
// is false if we do not know the suite.
func findTLS13CipherSuite(id uint16) (cipherSuiteInfo, bool) {
	for _, suite := range tls13CipherSuites {
		if suite.ID == id {
			return suite, true
		}
	}
	return cipherSuiteInfo{}, false
}

// ---------------------------------------------------------------------------
// Key exchange groups
// ---------------------------------------------------------------------------

// A "group" is the mathematical setting used for key exchange: an elliptic
// curve, a finite-field Diffie-Hellman group, or a post-quantum algorithm
// (ML-KEM), possibly combined with a classical curve ("hybrid").
type groupInfo struct {
	ID   uint16
	Name string
	Type string
	// Primitives are the building blocks the group is made of, used to
	// classify it against the security policy (see the policy package).
	Primitives []string
}

// Group type descriptions used in the report.
const (
	groupEllipticCurve   = "elliptic curve"
	groupFiniteField     = "finite-field Diffie-Hellman"
	groupHybridPQ        = "hybrid post-quantum (ML-KEM + elliptic curve)"
	groupPostQuantum     = "post-quantum (ML-KEM only)"
	groupObsoleteDraftPQ = "obsolete draft post-quantum hybrid"
	groupPreStandardPQ   = "ML-KEM under a pre-standard number"
)

// tls13Groups are the groups we test for TLS 1.3. They are offered in this
// order, best first, as a careful client would: post-quantum, then the sound
// classical groups, then the weak or obsolete ones. A server that follows the
// client's order therefore shows what such a client is given.
var tls13Groups = []groupInfo{
	{0x11EC, "X25519MLKEM768", groupHybridPQ, []string{"X25519", "ML-KEM-768"}},
	{0x11EB, "SecP256r1MLKEM768", groupHybridPQ, []string{"P-256", "ML-KEM-768"}},
	{0x11ED, "SecP384r1MLKEM1024", groupHybridPQ, []string{"P-384", "ML-KEM-1024"}},
	{0x0200, "MLKEM512", groupPostQuantum, []string{"ML-KEM-512"}},
	{0x0201, "MLKEM768", groupPostQuantum, []string{"ML-KEM-768"}},
	{0x0202, "MLKEM1024", groupPostQuantum, []string{"ML-KEM-1024"}},
	{0x001D, "x25519", groupEllipticCurve, []string{"X25519"}},
	{0x001E, "x448", groupEllipticCurve, []string{"X448"}},
	{0x0017, "secp256r1 (P-256)", groupEllipticCurve, []string{"P-256"}},
	{0x0018, "secp384r1 (P-384)", groupEllipticCurve, []string{"P-384"}},
	{0x0019, "secp521r1 (P-521)", groupEllipticCurve, []string{"P-521"}},
	{0x001F, "brainpoolP256r1tls13", groupEllipticCurve, []string{"brainpoolP256r1"}},
	{0x0020, "brainpoolP384r1tls13", groupEllipticCurve, []string{"brainpoolP384r1"}},
	{0x0021, "brainpoolP512r1tls13", groupEllipticCurve, []string{"brainpoolP512r1"}},
	// The obsolete draft is offered after the sound classical groups: a careful
	// client would not put it first.
	{0x6399, "X25519Kyber768Draft00", groupObsoleteDraftPQ, []string{"X25519", "Kyber-draft"}},
	{0x0100, "ffdhe2048", groupFiniteField, []string{"FFDH-2048"}},
	{0x0101, "ffdhe3072", groupFiniteField, []string{"FFDH-3072"}},
	{0x0102, "ffdhe4096", groupFiniteField, []string{"FFDH-4096"}},
	{0x0103, "ffdhe6144", groupFiniteField, []string{"FFDH-6144"}},
	{0x0104, "ffdhe8192", groupFiniteField, []string{"FFDH-8192"}},
}

// legacyCurves are the elliptic curves we test for ECDHE in TLS 1.0 to 1.2.
var legacyCurves = []groupInfo{
	{0x001D, "x25519", groupEllipticCurve, []string{"X25519"}},
	{0x001E, "x448", groupEllipticCurve, []string{"X448"}},
	{0x0017, "secp256r1 (P-256)", groupEllipticCurve, []string{"P-256"}},
	{0x0018, "secp384r1 (P-384)", groupEllipticCurve, []string{"P-384"}},
	{0x0019, "secp521r1 (P-521)", groupEllipticCurve, []string{"P-521"}},
	{0x001A, "brainpoolP256r1", groupEllipticCurve, []string{"brainpoolP256r1"}},
	{0x001B, "brainpoolP384r1", groupEllipticCurve, []string{"brainpoolP384r1"}},
	{0x001C, "brainpoolP512r1", groupEllipticCurve, []string{"brainpoolP512r1"}},
	{0x0016, "secp256k1", groupEllipticCurve, []string{"secp256k1"}},
	{0x0015, "secp224r1", groupEllipticCurve, []string{"P-224"}},
	{0x0013, "secp192r1", groupEllipticCurve, []string{"P-192"}},
}

// preStandardGroups are numbers some software gave pure ML-KEM before
// IANA assigned 0x0200-0x0202. They are never offered by the scan (no
// server is expected to choose them), only named when a client offers
// one, so it is classified rather than "unknown": a server that knows
// only the standard numbers will not choose them, so the client gets no
// post-quantum key exchange from them. They are not counted as
// post-quantum, like the Kyber draft.
var preStandardGroups = []groupInfo{
	// Bouncy Castle 1.80 and older (org.bouncycastle.tls.NamedGroup):
	// the numbers spell the size. 1.81 moved to IANA's numbers.
	{0x0512, "MLKEM512 (pre-standard number)", groupPreStandardPQ, []string{"Pre-standard-ML-KEM"}},
	{0x0768, "MLKEM768 (pre-standard number)", groupPreStandardPQ, []string{"Pre-standard-ML-KEM"}},
	{0x1024, "MLKEM1024 (pre-standard number)", groupPreStandardPQ, []string{"Pre-standard-ML-KEM"}},
	// The Open Quantum Safe project's numbers, used by older releases
	// of its OpenSSL provider and kept by Bouncy Castle as OQS_mlkem*.
	{0x0247, "OQS mlkem512 (pre-standard number)", groupPreStandardPQ, []string{"Pre-standard-ML-KEM"}},
	{0x0248, "OQS mlkem768 (pre-standard number)", groupPreStandardPQ, []string{"Pre-standard-ML-KEM"}},
	{0x0249, "OQS mlkem1024 (pre-standard number)", groupPreStandardPQ, []string{"Pre-standard-ML-KEM"}},
}

// Group numbers we need to refer to by name in the code.
const (
	groupX25519    uint16 = 0x001D
	groupSecp256r1 uint16 = 0x0017
	groupSecp384r1 uint16 = 0x0018
	groupSecp521r1 uint16 = 0x0019
)

// groupIDs returns just the numbers from a list of groups.
func groupIDs(groups []groupInfo) []uint16 {
	ids := []uint16{}
	for _, group := range groups {
		ids = append(ids, group.ID)
	}
	return ids
}

// ---------------------------------------------------------------------------
// Signature schemes
// ---------------------------------------------------------------------------

// A signature scheme is how the server signs the handshake to prove it owns
// the private key behind its certificate. TLS 1.2 and 1.3 negotiate these.
type signatureSchemeInfo struct {
	ID   uint16
	Name string
	// Primitives are the building blocks the scheme is made of, used to
	// classify it against the security policy (see the policy package).
	Primitives []string
}

// signatureSchemes are the schemes we test, newest and strongest first.
var signatureSchemes = []signatureSchemeInfo{
	{0x0904, "mldsa44", []string{"ML-DSA-44"}},
	{0x0905, "mldsa65", []string{"ML-DSA-65"}},
	{0x0906, "mldsa87", []string{"ML-DSA-87"}},
	{0x0807, "ed25519", []string{"Ed25519"}},
	{0x0808, "ed448", []string{"Ed448"}},
	{0x0403, "ecdsa_secp256r1_sha256", []string{"ECDSA", "P-256", "SHA-256"}},
	{0x0503, "ecdsa_secp384r1_sha384", []string{"ECDSA", "P-384", "SHA-384"}},
	{0x0603, "ecdsa_secp521r1_sha512", []string{"ECDSA", "P-521", "SHA-512"}},
	{0x081A, "ecdsa_brainpoolP256r1tls13_sha256", []string{"ECDSA", "brainpoolP256r1", "SHA-256"}},
	{0x081B, "ecdsa_brainpoolP384r1tls13_sha384", []string{"ECDSA", "brainpoolP384r1", "SHA-384"}},
	{0x081C, "ecdsa_brainpoolP512r1tls13_sha512", []string{"ECDSA", "brainpoolP512r1", "SHA-512"}},
	{0x0804, "rsa_pss_rsae_sha256", []string{"RSA", "RSA-PSS", "SHA-256"}},
	{0x0805, "rsa_pss_rsae_sha384", []string{"RSA", "RSA-PSS", "SHA-384"}},
	{0x0806, "rsa_pss_rsae_sha512", []string{"RSA", "RSA-PSS", "SHA-512"}},
	{0x0809, "rsa_pss_pss_sha256", []string{"RSA", "RSA-PSS", "SHA-256"}},
	{0x080A, "rsa_pss_pss_sha384", []string{"RSA", "RSA-PSS", "SHA-384"}},
	{0x080B, "rsa_pss_pss_sha512", []string{"RSA", "RSA-PSS", "SHA-512"}},
	{0x0401, "rsa_pkcs1_sha256", []string{"RSA", "PKCS1-v1.5", "SHA-256"}},
	{0x0501, "rsa_pkcs1_sha384", []string{"RSA", "PKCS1-v1.5", "SHA-384"}},
	{0x0601, "rsa_pkcs1_sha512", []string{"RSA", "PKCS1-v1.5", "SHA-512"}},
	{0x0301, "rsa_pkcs1_sha224 (legacy)", []string{"RSA", "PKCS1-v1.5", "SHA-224"}},
	{0x0303, "ecdsa_sha224 (legacy)", []string{"ECDSA", "SHA-224"}},
	{0x0201, "rsa_pkcs1_sha1 (legacy)", []string{"RSA", "PKCS1-v1.5", "SHA-1"}},
	{0x0203, "ecdsa_sha1 (legacy)", []string{"ECDSA", "SHA-1"}},
	{0x0602, "dsa_sha512 (legacy)", []string{"DSA", "SHA-512"}},
	{0x0502, "dsa_sha384 (legacy)", []string{"DSA", "SHA-384"}},
	{0x0402, "dsa_sha256 (legacy)", []string{"DSA", "SHA-256"}},
	{0x0302, "dsa_sha224 (legacy)", []string{"DSA", "SHA-224"}},
	{0x0202, "dsa_sha1 (legacy)", []string{"DSA", "SHA-1"}},
}

// Three ECDSA schemes are named after a curve, but the curve only counts in
// TLS 1.3. In TLS 1.2 (RFC 5246, kept by RFC 8446 section 4.2.3)
// "ecdsa_secp256r1_sha256" only means "ECDSA with SHA-256": the curve is
// whatever the certificate's key uses, so a server with a P-384 key may
// well sign with it. Reporting P-256 there would be wrong.
var curveOnlyInTLS13 = map[uint16]bool{0x0403: true, 0x0503: true, 0x0603: true}

// describeTLS12Scheme describes a signature scheme as used in TLS 1.2.
// Most schemes mean the same as in TLS 1.3. The three in curveOnlyInTLS13
// get a different name, so they are not mixed up with the TLS 1.3 meaning
// in the policy or the CBOM, and their curve primitive is replaced by
// keyCurve: the curve of the key that signed ("P-384"), or "" for a list
// a client offered, where any curve may be used.
//
// The names say what the scheme means in TLS 1.2, for example
// "ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's
// P-384 key)" and "ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, on any
// curve)". A policy rule for one of these schemes must use the name as shown.
func describeTLS12Scheme(scheme signatureSchemeInfo, keyCurve string) SchemeReport {
	report := SchemeReport{ID: hexID(scheme.ID), Name: scheme.Name, Primitives: scheme.Primitives}
	if !curveOnlyInTLS13[scheme.ID] {
		return report
	}

	// Keep everything but the curve named in the scheme.
	primitives := []string{}
	for _, primitive := range scheme.Primitives {
		if !strings.HasPrefix(primitive, "P-") {
			primitives = append(primitives, primitive)
		}
	}
	hash := primitives[len(primitives)-1] // the scheme's last primitive: "SHA-384"
	if keyCurve == "" {
		report.Name = scheme.Name + " (TLS 1.2: ECDSA with " + hash + ", on any curve)"
	} else {
		report.Name = scheme.Name + " (TLS 1.2: ECDSA with " + hash + ", using the server's " + keyCurve + " key)"
		// Put the key's curve where the scheme's curve was: after "ECDSA".
		primitives = append([]string{primitives[0], keyCurve}, primitives[1:]...)
	}
	report.Primitives = primitives
	return report
}

// signatureSchemeIDs returns the numbers of every scheme we know.
func signatureSchemeIDs() []uint16 {
	ids := []uint16{}
	for _, scheme := range signatureSchemes {
		ids = append(ids, scheme.ID)
	}
	return ids
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// hexID formats a TLS number the way the standards documents write it.
func hexID(id uint16) string {
	return fmt.Sprintf("0x%04X", id)
}

// containsID reports whether a list of numbers contains the given number.
func containsID(list []uint16, id uint16) bool {
	for _, item := range list {
		if item == id {
			return true
		}
	}
	return false
}

// removeID returns the list without the given number.
func removeID(list []uint16, id uint16) []uint16 {
	result := []uint16{}
	for _, item := range list {
		if item != id {
			result = append(result, item)
		}
	}
	return result
}

// ---------------------------------------------------------------------------
// Primitives: the building blocks of each algorithm
// ---------------------------------------------------------------------------
//
// The security policy (see the policy package) classifies building blocks
// such as "P-256" or "SHA-1". These functions say which building blocks each
// TLS algorithm is made of. They describe facts, not policy.

// cipherSuitePrimitives works out the building blocks of a cipher suite.
//
// Cipher suite names are systematic, so most of the work is reading the
// name: for example TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 is ECDHE key
// exchange, RSA authentication, AES-128 in GCM mode, and SHA-256.
func cipherSuitePrimitives(suite cipherSuiteInfo) []string {
	primitives := []string{}

	// Key exchange and authentication (not part of TLS 1.3 suites).
	switch suite.KeyExchange {
	case "RSA":
		primitives = append(primitives, "RSA-key-transport")
	case "RSA_EXPORT":
		primitives = append(primitives, "RSA-key-transport", "EXPORT")
	case "DHE":
		primitives = append(primitives, "DHE")
	case "DHE_EXPORT":
		primitives = append(primitives, "DHE", "EXPORT")
	case "ECDHE":
		primitives = append(primitives, "ECDHE")
	case "ECDH":
		primitives = append(primitives, "ECDH-static")
	case "PSK":
		primitives = append(primitives, "PSK")
	case "ECDHE_PSK":
		primitives = append(primitives, "ECDHE", "PSK")
	case "DHE_PSK":
		primitives = append(primitives, "DHE", "PSK")
	}
	switch suite.Authentication {
	case "RSA":
		primitives = append(primitives, "RSA")
	case "ECDSA":
		primitives = append(primitives, "ECDSA")
	case "DSA":
		primitives = append(primitives, "DSA")
	case "none":
		primitives = append(primitives, "anonymous")
	}

	// The symmetric part: the text after "_WITH_" (or, for TLS 1.3
	// suites, after "TLS_").
	symmetric := suite.Name
	if i := strings.Index(symmetric, "_WITH_"); i >= 0 {
		symmetric = symmetric[i+len("_WITH_"):]
	} else {
		symmetric = strings.TrimPrefix(symmetric, "TLS_")
	}

	// The cipher.
	switch {
	case strings.Contains(symmetric, "CHACHA20_POLY1305"):
		primitives = append(primitives, "ChaCha20-Poly1305")
	case strings.Contains(symmetric, "AES_128"):
		primitives = append(primitives, "AES-128")
	case strings.Contains(symmetric, "AES_256"):
		primitives = append(primitives, "AES-256")
	case strings.Contains(symmetric, "ARIA_128"):
		primitives = append(primitives, "ARIA-128")
	case strings.Contains(symmetric, "ARIA_256"):
		primitives = append(primitives, "ARIA-256")
	case strings.Contains(symmetric, "CAMELLIA_128"):
		primitives = append(primitives, "Camellia-128")
	case strings.Contains(symmetric, "CAMELLIA_256"):
		primitives = append(primitives, "Camellia-256")
	case strings.Contains(symmetric, "3DES"):
		primitives = append(primitives, "3DES")
	case strings.Contains(symmetric, "DES40"):
		primitives = append(primitives, "DES-40")
	case strings.Contains(symmetric, "DES_CBC"):
		primitives = append(primitives, "DES")
	case strings.Contains(symmetric, "RC4"):
		primitives = append(primitives, "RC4")
	case strings.Contains(symmetric, "SEED"):
		primitives = append(primitives, "SEED")
	case strings.Contains(symmetric, "IDEA"):
		primitives = append(primitives, "IDEA")
	case strings.HasPrefix(symmetric, "NULL"):
		primitives = append(primitives, "NULL-cipher")
	}

	// The mode.
	switch {
	case strings.Contains(symmetric, "_GCM"):
		primitives = append(primitives, "GCM")
	case strings.Contains(symmetric, "_CCM_8"):
		primitives = append(primitives, "CCM-8")
	case strings.Contains(symmetric, "_CCM"):
		primitives = append(primitives, "CCM")
	case strings.Contains(symmetric, "_CBC"):
		primitives = append(primitives, "CBC")
	}

	// The hash, at the end of the name. A plain "_SHA" means HMAC with
	// SHA-1.
	switch {
	case strings.HasSuffix(symmetric, "_SHA256"):
		primitives = append(primitives, "SHA-256")
	case strings.HasSuffix(symmetric, "_SHA384"):
		primitives = append(primitives, "SHA-384")
	case strings.HasSuffix(symmetric, "_SHA"):
		primitives = append(primitives, "HMAC-SHA-1")
	case strings.HasSuffix(symmetric, "_MD5"):
		primitives = append(primitives, "HMAC-MD5")
	}
	return primitives
}

// versionPrimitives gives the building block for a TLS version, such as
// "TLS-1.2".
func versionPrimitives(version uint16) []string {
	return []string{strings.ReplaceAll(versionName(version), " ", "-")}
}

// ffdhPrimitive names a finite-field Diffie-Hellman group by its size,
// rounded down to a standard size: a 2050-bit prime counts as "FFDH-2048".
func ffdhPrimitive(bits int) string {
	sizes := []int{8192, 6144, 4096, 3072, 2048, 1536, 1024, 768}
	for _, size := range sizes {
		if bits >= size {
			return fmt.Sprintf("FFDH-%d", size)
		}
	}
	return "FFDH-below-768"
}

// AllPrimitives lists every building block any TLS algorithm we test can
// be made of. The tests use it to check the built-in policy covers them all.
func AllPrimitives() []string {
	all := append([]string{"SSL-3.0"}, dtlsPrimitives...) // SSL 3.0 only from clients: see describeOfferedVersion
	for _, version := range allVersions {
		all = append(all, versionPrimitives(version)...)
	}
	for _, suite := range legacyCipherSuites {
		all = append(all, cipherSuitePrimitives(suite)...)
	}
	for _, suite := range tls13CipherSuites {
		all = append(all, cipherSuitePrimitives(suite)...)
	}
	for _, suite := range pskCipherSuites {
		all = append(all, cipherSuitePrimitives(suite)...)
	}
	for _, group := range append(append(append([]groupInfo{}, tls13Groups...), legacyCurves...), preStandardGroups...) {
		all = append(all, group.Primitives...)
	}
	for _, scheme := range signatureSchemes {
		all = append(all, scheme.Primitives...)
	}
	for _, bits := range []int{512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192} {
		all = append(all, ffdhPrimitive(bits))
	}
	return all
}

// AllAlgorithmNames lists every name the TLS scanner can report for a
// version, cipher suite, group or signature scheme. A policy file's
// "algorithms" rules are matched against these names, so the policy package
// uses the list to catch a misspelt one.
func AllAlgorithmNames() []string {
	names := []string{"SSL 3.0", "DTLS 1.0", "DTLS 1.2", "DTLS 1.3"} // SSL 3.0 only from clients
	for _, version := range allVersions {
		names = append(names, versionName(version))
	}
	for _, list := range [][]cipherSuiteInfo{legacyCipherSuites, tls13CipherSuites, pskCipherSuites} {
		for _, suite := range list {
			names = append(names, suite.Name)
		}
	}
	for _, list := range [][]groupInfo{tls13Groups, legacyCurves, preStandardGroups} {
		for _, group := range list {
			names = append(names, group.Name)
		}
	}
	for _, scheme := range signatureSchemes {
		names = append(names, scheme.Name)
	}
	return names
}

// BestFirst lists the names of the versions, cipher suites, groups and
// signature schemes the tables above know, best first within each kind.
// The reports use it to put their findings in a fixed order, so that they
// do not depend on the order a client or server sent. The tables are
// already best first (the TLS 1.0 to 1.2 suites are sorted by offerRank);
// the versions are written out here newest first.
func BestFirst() []string {
	names := []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSL 3.0", "DTLS 1.3", "DTLS 1.2", "DTLS 1.0"}
	for _, list := range [][]cipherSuiteInfo{tls13CipherSuites, legacyCipherSuites, pskCipherSuites} {
		for _, suite := range list {
			names = append(names, suite.Name)
		}
	}
	for _, list := range [][]groupInfo{tls13Groups, legacyCurves, preStandardGroups} {
		for _, group := range list {
			names = append(names, group.Name)
		}
	}
	for _, scheme := range signatureSchemes {
		names = append(names, scheme.Name)
	}
	return names
}
