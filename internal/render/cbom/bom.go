// Package cbom turns a scan report into a CycloneDX CBOM (Cryptography Bill
// of Materials): a standard JSON format for listing the cryptography a
// system uses, which other tools can read.
//
// The format is CycloneDX version 1.7. Its specification and schema are at
// https://cyclonedx.org/specification/overview/ and the cryptography part
// is described at https://cyclonedx.org/capabilities/cbom/.
//
// # HOW THE SCAN MAPS ONTO A CBOM
//
// A CBOM is a list of "components". Each cryptographic component has one of
// four asset types:
//
//	protocol                 TLS 1.2, TLS 1.3, SSH 2.0, IKEv2 ...
//	algorithm                x25519, ecdsa_secp256r1_sha256, AES-GCM ...
//	certificate              each X.509 certificate the server sent
//	related-crypto-material  each public key (certificate keys, SSH host keys),
//	                         and private key files (from their public part)
//
// Components point at each other by their "bom-ref" (an identifier unique
// within the file): a protocol lists the algorithms it offers, a certificate
// points at its public key and signature algorithm, and a public key points
// at its algorithm.
//
// Things CycloneDX has no field for, such as a server's IP address, are
// added as "properties" (name/value pairs) whose names start with
// "clavesight:".
//
// The CBOM holds facts only: what was found, and the strength of each
// algorithm from published tables (classicalSecurityLevel from NIST SP
// 800-57, nistQuantumSecurityLevel from FIPS 203 and 204). The security
// policy's verdicts (compliant, non-compliant ...) and the post-quantum
// readiness answers are opinions, so they are left to the reports. A
// system that reads the CBOM can then apply its own policy, and an
// environment CBOM made from scans run with different policies is not a
// mixture of their verdicts.
//
// This file defines the CycloneDX structures. build.go fills them in.
package cbom

import "strings"

// SpecVersion is the CycloneDX version produced.
const SpecVersion = "1.7"

// BOM is a complete CycloneDX document.
type BOM struct {
	BOMFormat    string      `json:"bomFormat"`    // always "CycloneDX"
	SpecVersion  string      `json:"specVersion"`  // "1.7"
	SerialNumber string      `json:"serialNumber"` // a unique "urn:uuid:..." for this document
	Version      int         `json:"version"`      // revision of this document: always 1
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`

	// Dependencies links a certificate to the certificate that issued it,
	// and, in an environment-wide CBOM (see environment.go), each server,
	// client or host to its protocols, libraries and trusted roots.
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

// Dependency says which components one component uses.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
	// Provides lists what this component implements (since CycloneDX 1.6): a
	// library pointing at the algorithm components it provides, such as
	// the hybrid ML-KEM group X25519MLKEM768. CBOM tools can then follow
	// it to each algorithm's nistQuantumSecurityLevel.
	Provides []string `json:"provides,omitempty"`
}

// Metadata says when the BOM was made, by what, and about what.
type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      Tools      `json:"tools"`
	Component  *Component `json:"component,omitempty"` // the server that was scanned
	Properties []Property `json:"properties,omitempty"`
}

// Tools lists the programs that made the BOM.
type Tools struct {
	Components []Component `json:"components"`
}

// Component is one thing in the BOM. For this program it is almost always a
// cryptographic asset.
type Component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Publisher        string            `json:"publisher,omitempty"` // who made it (Windows programs and files)
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	Purl             string            `json:"purl,omitempty"` // package URL, for libraries from packages
	Hashes           []Hash            `json:"hashes,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

// Hash is a fingerprint of a component, such as a certificate's SHA-256.
type Hash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"` // lower-case hex
}

// Property is a free-form name and value.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CryptoProperties describes a cryptographic asset. Exactly one of the four
// detail parts is filled in, matching AssetType.
type CryptoProperties struct {
	AssetType string `json:"assetType"`
	// OID is the algorithm's registered object identifier, when one names
	// it exactly (see oids.go); for a key, its key algorithm's.
	OID                             string                           `json:"oid,omitempty"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
}

// AlgorithmProperties describes an algorithm.
type AlgorithmProperties struct {
	// Primitive is the kind of algorithm: "key-agree", "kem", "signature",
	// "pke" (public-key encryption, such as RSA), "ae" (authenticated
	// encryption), "block-cipher", "mac", "hash" and so on.
	Primitive string `json:"primitive"`

	// AlgorithmFamily is the family from CycloneDX's own list ("AES",
	// "SHA-2", "ECDSA", "ML-KEM" ...), when one fits (see levels.go).
	AlgorithmFamily string `json:"algorithmFamily,omitempty"`

	// ParameterSetIdentifier is the variant, for example "768" for
	// ML-KEM-768 or "2048" for a 2048-bit Diffie-Hellman prime.
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`

	// EllipticCurve is the elliptic curve, named as at
	// https://neuromancer.sk/std/ (for example "nist/P-256" or
	// "other/Curve25519"). CycloneDX 1.7 checks the name against its list.
	EllipticCurve string `json:"ellipticCurve,omitempty"`

	Mode            string   `json:"mode,omitempty"`    // "cbc", "gcm", "ccm" ...
	Padding         string   `json:"padding,omitempty"` // "pkcs1v15" ...
	CryptoFunctions []string `json:"cryptoFunctions,omitempty"`

	// NISTQuantumSecurityLevel is the NIST post-quantum security category
	// (1 to 5), or 0 for algorithms a quantum computer could break, such
	// as RSA and elliptic curves. Left out when not known. It is a
	// pointer so that 0 can be told apart from "left out".
	NISTQuantumSecurityLevel *int `json:"nistQuantumSecurityLevel,omitempty"`

	// ClassicalSecurityLevel is the strength against ordinary computers,
	// in bits (128 for AES-128), when it is clear (see levels.go).
	ClassicalSecurityLevel *int `json:"classicalSecurityLevel,omitempty"`
}

// CertificateProperties describes a certificate.
type CertificateProperties struct {
	SerialNumber      string `json:"serialNumber,omitempty"` // hexadecimal
	SubjectName       string `json:"subjectName,omitempty"`
	IssuerName        string `json:"issuerName,omitempty"`
	NotValidBefore    string `json:"notValidBefore,omitempty"` // RFC 3339 date and time
	NotValidAfter     string `json:"notValidAfter,omitempty"`
	CertificateFormat string `json:"certificateFormat,omitempty"` // "X.509" or "OpenSSH"

	// RelatedCryptographicAssets points at the certificate's public key
	// and the algorithm it was signed with (CycloneDX 1.6 had
	// subjectPublicKeyRef and signatureAlgorithmRef for these).
	RelatedCryptographicAssets []RelatedAsset `json:"relatedCryptographicAssets,omitempty"`

	// Fingerprint is, as CycloneDX 1.7 defines it, the hash of the
	// certificate without its signature (the "to be signed" part). The
	// usual fingerprint, of the whole certificate, is in the component's
	// hashes.
	Fingerprint *Hash `json:"fingerprint,omitempty"`

	// CertificateExtensions lists the certificate's extensions, in the
	// certificate's own order.
	CertificateExtensions []CertificateExtension `json:"certificateExtensions,omitempty"`
}

// RelatedAsset is a link from one cryptographic component to another:
// its bom-ref, and what kind of thing it is ("algorithm", "certificate"
// or "publicKey"). See related.
type RelatedAsset struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

// related turns a list of bom-refs into links, working out each one's
// kind from the start of its bom-ref ("algorithm:...", "certificate:...",
// "key:...": see build.go), so callers can keep working with plain lists.
// A bom-ref that is in the list twice (two Diffie-Hellman primes of one size)
// gets one link.
func related(refs []string) []RelatedAsset {
	if len(refs) == 0 {
		return nil
	}
	links := []RelatedAsset{}
	for _, ref := range appendNew(nil, refs) {
		kind := "other"
		switch {
		case strings.HasPrefix(ref, "algorithm:"):
			kind = "algorithm"
		case strings.HasPrefix(ref, "certificate:"):
			kind = "certificate"
		case strings.HasPrefix(ref, "key:"):
			kind = "publicKey"
		}
		links = append(links, RelatedAsset{Type: kind, Ref: ref})
	}
	return links
}

// RelatedCryptoMaterialProperties describes a key.
type RelatedCryptoMaterialProperties struct {
	Type           string `json:"type"` // "public-key", or "private-key" for a key file
	ID             string `json:"id,omitempty"`
	Size           int    `json:"size,omitempty"` // in bits
	ExpirationDate string `json:"expirationDate,omitempty"`

	// RelatedCryptographicAssets points at the key's algorithm (CycloneDX
	// 1.6 had algorithmRef for it).
	RelatedCryptographicAssets []RelatedAsset `json:"relatedCryptographicAssets,omitempty"`
}

// ProtocolProperties describes a protocol version.
type ProtocolProperties struct {
	Type                string               `json:"type"` // "tls", "dtls", "ssh", "ike" or "other"
	Version             string               `json:"version,omitempty"`
	CipherSuites        []CipherSuite        `json:"cipherSuites,omitempty"`
	IKEv2TransformTypes *IKEv2TransformTypes `json:"ikev2TransformTypes,omitempty"`

	// RelatedCryptographicAssets points at the other cryptographic
	// components this protocol uses: key exchange groups, signature
	// schemes, ciphers, certificates and keys (CycloneDX 1.6 had
	// cryptoRefArray for these). Made from a list of bom-refs by related.
	RelatedCryptographicAssets []RelatedAsset `json:"relatedCryptographicAssets,omitempty"`
}

// CipherSuite is one TLS cipher suite.
type CipherSuite struct {
	Name string `json:"name"`

	// Identifiers are the suite's two code bytes, for example
	// ["0xC0", "0x2F"] for TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.
	Identifiers []string `json:"identifiers,omitempty"`

	// Algorithms are the bom-refs of the suite's cipher, MAC or key
	// derivation, and RSA key transport if it uses it (see suites.go).
	Algorithms []string `json:"algorithms,omitempty"`

	// TLSGroups and TLSSignatureSchemes are the names of the groups and signature schemes
	// that go with the suite, for a suite that leaves the choice open.
	TLSGroups           []string `json:"tlsGroups,omitempty"`
	TLSSignatureSchemes []string `json:"tlsSignatureSchemes,omitempty"`
}

// IKEv2TransformTypes lists the IKEv2 algorithms by transform type. In
// CycloneDX 1.7 each is a small object pointing at its algorithm
// component (1.6 had only the bom-refs).
type IKEv2TransformTypes struct {
	Encryption  []IKEv2Encryption  `json:"encr,omitempty"`  // transform type 1
	PRF         []IKEv2Named       `json:"prf,omitempty"`   // transform type 2
	Integrity   []IKEv2Named       `json:"integ,omitempty"` // transform type 3
	KeyExchange []IKEv2KeyExchange `json:"ke,omitempty"`    // types 4 and 6 (RFC 9370)
}

// IKEv2Encryption is one IKEv2 encryption algorithm.
type IKEv2Encryption struct {
	Name      string `json:"name,omitempty"`
	KeyLength int    `json:"keyLength,omitempty"` // in bits, when the algorithm takes one
	Algorithm string `json:"algorithm"`           // bom-ref of its algorithm component
}

// IKEv2Named is one IKEv2 PRF or integrity algorithm.
type IKEv2Named struct {
	Name      string `json:"name,omitempty"`
	Algorithm string `json:"algorithm"`
}

// IKEv2KeyExchange is one IKEv2 key exchange method, with its number
// ("group") from IANA's list.
type IKEv2KeyExchange struct {
	Group     int    `json:"group,omitempty"`
	Algorithm string `json:"algorithm"`
}
