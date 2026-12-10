// Package cbom turns a scan report into a CycloneDX CBOM (Cryptography Bill
// of Materials): a standard JSON format for listing the cryptography a
// system uses, which other tools can read.
//
// The format is CycloneDX version 1.6. Its specification and schema are at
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
//	related-crypto-material  each public key (certificate keys, SSH host keys)
//
// Components point at each other by their "bom-ref" (an identifier unique
// within the file): a protocol lists the algorithms it offers, a certificate
// points at its public key and signature algorithm, and a public key points
// at its algorithm.
//
// Things CycloneDX has no field for, such as the security policy's
// classification, are added as "properties" (name/value pairs) whose names
// start with "clavesight:".
//
// This file defines the CycloneDX structures. build.go fills them in.
package cbom

// SpecVersion is the CycloneDX version produced.
const SpecVersion = "1.6"

// BOM is a complete CycloneDX document.
type BOM struct {
	BOMFormat    string      `json:"bomFormat"`    // always "CycloneDX"
	SpecVersion  string      `json:"specVersion"`  // "1.6"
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
	// Provides lists what this component implements (CycloneDX 1.6): a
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
	AssetType                       string                           `json:"assetType"`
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

	// ParameterSetIdentifier is the variant, for example "768" for
	// ML-KEM-768 or "2048" for a 2048-bit Diffie-Hellman prime.
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`

	// Curve is the elliptic curve, named as at https://neuromancer.sk/std/
	// (for example "nist/P-256" or "other/Curve25519").
	Curve string `json:"curve,omitempty"`

	Mode            string   `json:"mode,omitempty"`    // "cbc", "gcm", "ccm" ...
	Padding         string   `json:"padding,omitempty"` // "pkcs1v15" ...
	CryptoFunctions []string `json:"cryptoFunctions,omitempty"`

	// NISTQuantumSecurityLevel is the NIST post-quantum security category
	// (1 to 5), or 0 for algorithms a quantum computer could break, such
	// as RSA and elliptic curves. Left out when not known. It is a
	// pointer so that 0 can be told apart from "left out".
	NISTQuantumSecurityLevel *int `json:"nistQuantumSecurityLevel,omitempty"`
}

// CertificateProperties describes a certificate.
type CertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"` // RFC 3339 date and time
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"` // "X.509" or "OpenSSH"
}

// RelatedCryptoMaterialProperties describes a key.
type RelatedCryptoMaterialProperties struct {
	Type           string `json:"type"` // always "public-key" here
	ID             string `json:"id,omitempty"`
	AlgorithmRef   string `json:"algorithmRef,omitempty"`
	Size           int    `json:"size,omitempty"` // in bits
	ExpirationDate string `json:"expirationDate,omitempty"`
}

// ProtocolProperties describes a protocol version.
type ProtocolProperties struct {
	Type                string               `json:"type"` // "tls", "ssh", "ike" or "other"
	Version             string               `json:"version,omitempty"`
	CipherSuites        []CipherSuite        `json:"cipherSuites,omitempty"`
	IKEv2TransformTypes *IKEv2TransformTypes `json:"ikev2TransformTypes,omitempty"`

	// CryptoRefArray points at the other cryptographic components this
	// protocol uses: key exchange groups, signature schemes, certificates
	// and keys.
	CryptoRefArray []string `json:"cryptoRefArray,omitempty"`
}

// CipherSuite is one TLS cipher suite.
type CipherSuite struct {
	Name string `json:"name"`

	// Identifiers are the suite's two code bytes, for example
	// ["0xC0", "0x2F"] for TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.
	Identifiers []string `json:"identifiers,omitempty"`
}

// IKEv2TransformTypes lists the IKEv2 algorithms by transform type, each as
// a bom-ref to an algorithm component.
type IKEv2TransformTypes struct {
	Encryption  []string `json:"encr,omitempty"`  // transform type 1
	PRF         []string `json:"prf,omitempty"`   // transform type 2
	Integrity   []string `json:"integ,omitempty"` // transform type 3
	KeyExchange []string `json:"ke,omitempty"`    // types 4 and 6 (RFC 9370)
}
