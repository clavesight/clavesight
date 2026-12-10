package tlsscan

// This file looks up TLS versions, groups and signature schemes by name,
// for other parts of clavesight that read names from configuration files
// rather than from the network. For example, the host scan reads Red Hat's
// crypto policy, which lists groups as OpenSSL names ("X25519",
// "secp256r1", "x25519_mlkem768"), and Windows' SChannel settings, which
// use Windows' own names ("curve25519", "NistP256", "RSAE-PSS/SHA256").
// Looking them up here gives the same
// names and primitives the network scan reports, so a group allowed by the
// configuration and a group offered on the wire are classified alike.

import (
	"strings"
)

// groupAliases are other names for groups, as OpenSSL and its
// configuration files write them, mapped to the names in tls13Groups
// (lower case on both sides).
var groupAliases = map[string]string{
	"x25519_mlkem768": "x25519mlkem768",
	"mlkem768x25519":  "x25519mlkem768", // NSS's name
	"p256_mlkem768":   "secp256r1mlkem768",
	"p384_mlkem1024":  "secp384r1mlkem1024",
	"p-256":           "secp256r1",
	"p-384":           "secp384r1",
	"p-521":           "secp521r1",
	"prime256v1":      "secp256r1",
	// Windows (SChannel's "supported groups" list).
	"curve25519":          "x25519",
	"nistp192":            "secp192r1",
	"nistp224":            "secp224r1",
	"nistp256":            "secp256r1",
	"nistp384":            "secp384r1",
	"nistp521":            "secp521r1",
	"secp256r1_mlkem768":  "secp256r1mlkem768",
	"secp384r1_mlkem1024": "secp384r1mlkem1024",
}

// GroupByName finds a key exchange group by name, ignoring case, and
// returns the name the network scan uses for it ("secp256r1 (P-256)") and
// its primitives. found is false for a name not in the tables.
func GroupByName(name string) (canonical string, primitives []string, found bool) {
	wanted := strings.ToLower(strings.TrimSpace(name))
	if alias, isAlias := groupAliases[wanted]; isAlias {
		wanted = alias
	}
	for _, group := range append(append([]groupInfo{}, tls13Groups...), legacyCurves...) {
		if strings.ToLower(shortName(group.Name)) == wanted {
			return group.Name, group.Primitives, true
		}
	}
	return name, nil, false
}

// windowsGroupNames are the names Windows itself uses for key exchange
// groups in SChannel's list (`Get-TlsEccCurve`), in lower case.
var windowsGroupNames = map[string]bool{
	"curve25519": true, "nistp192": true, "nistp224": true, "nistp256": true,
	"nistp384": true, "nistp521": true, "x25519_mlkem768": true,
	"secp256r1_mlkem768": true, "secp384r1_mlkem1024": true,
}

// WindowsGroupByName is GroupByName for a name from SChannel's list. It
// accepts only the names Windows knows. `Enable-TlsEccCurve` takes any text,
// but Windows then ignores a name it does not know (checked on Windows 11
// 26H2: "X25519MLKEM768", without the underscore, switched nothing on), so
// such a name must not be taken for the real group.
func WindowsGroupByName(name string) (canonical string, primitives []string, found bool) {
	if !windowsGroupNames[strings.ToLower(strings.TrimSpace(name))] {
		return name, nil, false
	}
	return GroupByName(name)
}

// signatureAliases translate OpenSSL's "key+hash" names for signature
// schemes into the standard scheme names (lower case on both sides).
// "ECDSA+SHA256" is ecdsa_secp256r1_sha256 because TLS gives that scheme's
// number to ECDSA with SHA-256 on any curve in TLS 1.2.
var signatureAliases = map[string]string{
	"ecdsa+sha256":   "ecdsa_secp256r1_sha256",
	"ecdsa+sha384":   "ecdsa_secp384r1_sha384",
	"ecdsa+sha512":   "ecdsa_secp521r1_sha512",
	"ecdsa+sha224":   "ecdsa_sha224",
	"ecdsa+sha1":     "ecdsa_sha1",
	"rsa+sha256":     "rsa_pkcs1_sha256",
	"rsa+sha384":     "rsa_pkcs1_sha384",
	"rsa+sha512":     "rsa_pkcs1_sha512",
	"rsa+sha224":     "rsa_pkcs1_sha224",
	"rsa+sha1":       "rsa_pkcs1_sha1",
	"rsa-pss+sha256": "rsa_pss_rsae_sha256",
	"rsa-pss+sha384": "rsa_pss_rsae_sha384",
	"rsa-pss+sha512": "rsa_pss_rsae_sha512",
	"dsa+sha256":     "dsa_sha256",
	"dsa+sha384":     "dsa_sha384",
	"dsa+sha512":     "dsa_sha512",
	"dsa+sha224":     "dsa_sha224",
	"dsa+sha1":       "dsa_sha1",
	// Windows writes RSA-PSS with an RSA key as "RSAE-PSS/SHA256"; its
	// "/" is turned into "+" before the lookup.
	"rsae-pss+sha256": "rsa_pss_rsae_sha256",
	"rsae-pss+sha384": "rsa_pss_rsae_sha384",
	"rsae-pss+sha512": "rsa_pss_rsae_sha512",
}

// SignatureSchemeByName finds a signature scheme by its standard name
// ("rsa_pss_rsae_sha256", "mldsa65"), OpenSSL's "key+hash" form
// ("RSA+SHA256") or Windows' "key/hash" form ("RSA/SHA256"), ignoring
// case. It returns the name the network scan uses and its primitives.
// found is false for a name not in the table.
func SignatureSchemeByName(name string) (canonical string, primitives []string, found bool) {
	wanted := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "/", "+")
	if alias, isAlias := signatureAliases[wanted]; isAlias {
		wanted = alias
	}
	for _, scheme := range signatureSchemes {
		if strings.ToLower(shortName(scheme.Name)) == wanted {
			return scheme.Name, scheme.Primitives, true
		}
	}
	return name, nil, false
}

// CipherSuiteByName finds a cipher suite by its standard (IANA) name, as
// Windows lists them ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), ignoring
// case, and returns its number and primitives. Older Windows versions add
// the curve to some names ("..._SHA256_P256"); that ending is ignored, as
// the curves are listed separately. found is false for a name not in the
// tables.
func CipherSuiteByName(name string) (canonical string, id uint16, primitives []string, found bool) {
	wanted := strings.ToUpper(strings.TrimSpace(name))
	for _, curve := range []string{"_P256", "_P384", "_P521"} {
		wanted = strings.TrimSuffix(wanted, curve)
	}
	for _, list := range [][]cipherSuiteInfo{legacyCipherSuites, tls13CipherSuites, pskCipherSuites} {
		for _, suite := range list {
			if suite.Name == wanted {
				return suite.Name, suite.ID, cipherSuitePrimitives(suite), true
			}
		}
	}
	return name, 0, nil, false
}

// FFDHPrimitive names a finite-field Diffie-Hellman size as the policy
// knows it ("FFDH-2048"), for settings that give a minimum size.
func FFDHPrimitive(bits int) string {
	return ffdhPrimitive(bits)
}

// VersionsBetween lists the TLS versions from lowest to highest, as the
// network scan names them ("TLS 1.2"), each with its primitives. lowest
// and highest are written as OpenSSL writes them ("TLSv1.2"; "" means no
// limit). Versions this scanner does not know (SSL 3.0 and older) are left
// out.
func VersionsBetween(lowest, highest string) (names []string, primitives [][]string) {
	order := map[string]int{"tlsv1": 0, "tlsv1.0": 0, "tlsv1.1": 1, "tlsv1.2": 2, "tlsv1.3": 3}
	from, to := 0, len(allVersions)-1
	if position, known := order[strings.ToLower(strings.TrimSpace(lowest))]; known {
		from = position
	}
	if position, known := order[strings.ToLower(strings.TrimSpace(highest))]; known {
		to = position
	}
	for i := from; i <= to; i++ {
		names = append(names, versionName(allVersions[i]))
		primitives = append(primitives, versionPrimitives(allVersions[i]))
	}
	return names, primitives
}

// shortName drops a note in brackets from a name: "secp256r1 (P-256)"
// becomes "secp256r1", "rsa_pkcs1_sha1 (legacy)" becomes "rsa_pkcs1_sha1".
func shortName(name string) string {
	if before, _, found := strings.Cut(name, " ("); found {
		return before
	}
	return name
}
