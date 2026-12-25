package tlsreport

import "github.com/clavesight/clavesight/internal/data/certinfo"

// This file defines the shape of the scan results. The structures here are
// turned straight into JSON: the `json:"..."` tags give each field its JSON
// name. To change the output format later, this is the file to start from.

import "time"

// Report is the result of scanning one TLS server.
type Report struct {
	ServerNameSent   string               `json:"server_name_sent,omitempty"`
	ProtocolVersions []VersionReport      `json:"protocol_versions"`
	KeyExchange      KeyExchangeReport    `json:"key_exchange"`
	SignatureSchemes SignatureReport      `json:"signature_schemes"`
	CipherSuites     []CipherSuiteListing `json:"cipher_suites"`
	Certificates     []CertificateReport  `json:"certificates"`

	// SessionFeatures are the properties of the connection that are not
	// algorithms: extended master secret, secure renegotiation and so on
	// (see sessionfeatures.go). JSON and CBOM only; nil if not tested.
	SessionFeatures *SessionFeatures `json:"session_features"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// PlainTextStart is what the server sent when it answered with text
	// instead of TLS (a greeting such as "220 mail ESMTP"), from its first
	// bytes. It lets the caller see what the server really speaks. It is not
	// part of the report's output.
	PlainTextStart []byte `json:"-"`

	// AnsweredWithAlert is set when the server answered a hello with a TLS
	// alert: it speaks TLS, even if it refused everything. Not part of the
	// report's output.
	AnsweredWithAlert bool `json:"-"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// VersionReport says whether one TLS version is supported.
type VersionReport struct {
	Version   string `json:"version"`
	Supported bool   `json:"supported"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// KeyExchangeReport lists how the server can agree a shared secret.
type KeyExchangeReport struct {
	// TLS13Groups are the groups accepted for TLS 1.3, including any
	// post-quantum ones.
	TLS13Groups []GroupReport `json:"tls13_groups"`

	// TLS13GroupsPreference says whose order TLS13Groups is in, with the
	// same values as CipherSuiteListing.Preference: "server" (the list is
	// the server's order of preference), "client" (the server follows the
	// client's order, and the list is in the scanner's usual order) or ""
	// (not known). It can also be "first" (see PreferenceUnknownFirst).
	TLS13GroupsPreference string `json:"tls13_groups_preference,omitempty"`

	// LegacyECDHECurves are the curves accepted for ECDHE in TLS 1.2 or
	// older (tested with the newest of those the server supports).
	LegacyECDHECurves []GroupReport `json:"legacy_ecdhe_curves"`

	// LegacyECDHECurvesPreference is the same for LegacyECDHECurves.
	LegacyECDHECurvesPreference string `json:"legacy_ecdhe_curves_preference,omitempty"`

	// LegacyDHEGroups are the finite-field DH groups (by prime size) the
	// server used for DHE suites in TLS 1.2 or older.
	LegacyDHEGroups []DHEGroupReport `json:"legacy_dhe_groups"`

	// LegacyRSAKeyTransport is true if the server accepts suites where
	// the client encrypts the secret with the server's RSA key. These give
	// no forward secrecy.
	LegacyRSAKeyTransport bool `json:"legacy_rsa_key_transport"`
}

// DHEGroupReport describes one finite-field Diffie-Hellman group the
// server used, by the size of its prime.
type DHEGroupReport struct {
	Bits       int      `json:"bits"`
	Primitives []string `json:"primitives"`
}

// GroupReport describes one key exchange group.
type GroupReport struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// IsPostQuantum reports whether the group is a post-quantum one: ML-KEM on
// its own or in a hybrid with a classical group.
func (g GroupReport) IsPostQuantum() bool {
	return g.Type == groupHybridPQ || g.Type == groupPostQuantum
}

// SignatureReport lists the schemes the server will sign handshakes with.
type SignatureReport struct {
	TLS13 []SchemeReport `json:"tls13"`
	TLS12 []SchemeReport `json:"tls12"`
}

// SchemeReport describes one signature scheme.
type SchemeReport struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// CipherSuiteListing lists the suites accepted for one TLS version, in the
// order the server picked them.
type CipherSuiteListing struct {
	Version string              `json:"version"`
	Suites  []CipherSuiteReport `json:"suites"`

	// Preference says whose order the Suites are in. The scanner offers the
	// suites in its own order and the server picks one; a server that
	// enforces its own preference picks the same suite whatever order it is
	// offered, while one that follows the client picks the first it likes
	// from the client's list. The scanner offers them once more in the
	// reverse order to find out:
	//
	//	"server"  the server enforces its own order, so Suites is its
	//	          preference
	//	"client"  the server follows the client's order, so Suites is the
	//	          order the scanner offered them in: best first, as a careful
	//	          client would, which is what such a client is given
	//	""        not known: fewer than two suites, or the check got no answer
	Preference string `json:"preference,omitempty"`
}

// The values of CipherSuiteListing.Preference.
const (
	PreferenceServer = "server"
	PreferenceClient = "client"
	// PreferenceUnknownFirst: a client that offered every group, and put the
	// first one here first, was given it. Whether the server's own order or the
	// client's decided that is not known (a VNC server is not asked often
	// enough to tell).
	PreferenceUnknownFirst = "first"
)

// CipherSuiteReport describes one cipher suite, split into its asymmetric
// parts. For TLS 1.3 suites, which have no asymmetric parts, KeyExchange
// and Authentication say where in the report to look instead.
type CipherSuiteReport struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	KeyExchange    string `json:"key_exchange"`
	Authentication string `json:"authentication"`
	// Primitives are the building blocks this is made of, which the
	// security policy judges.
	Primitives []string `json:"primitives"`
}

// CertificateReport describes one server certificate and its chain.
type CertificateReport struct {
	Subject            string                   `json:"subject"`
	Issuer             string                   `json:"issuer"`
	SerialNumber       string                   `json:"serial_number"`
	DNSNames           []string                 `json:"dns_names"`
	NotBefore          time.Time                `json:"not_before"`
	NotAfter           time.Time                `json:"not_after"`
	PublicKey          certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                   `json:"signature_algorithm"`
	// IssuerKey is the key of the certificate authority that signed this
	// certificate, when its certificate is known (sent by the server, or
	// the root from the trust store); see findIssuer. The signature is
	// only as strong as this key, and a signature algorithm name such as
	// "ECDSA-SHA256" does not say which curve was used.
	IssuerKey *certinfo.PublicKeyReport `json:"issuer_key"`
	// IssuerFingerprint is that certificate's SHA-256 fingerprint, and
	// IssuerMatch how it was found: "signature checked", or "issuer name
	// and key identifier (signature not checked)" (Go does not check SHA-1
	// signatures).
	IssuerFingerprint string `json:"issuer_sha256_fingerprint,omitempty"`
	IssuerMatch       string `json:"issuer_match,omitempty"`
	// SubjectKeyID and AuthorityKeyID are the certificate's key
	// identifiers in hex: its own key's, and its issuer's. The
	// environment CBOM uses them to find the root of a chain the
	// scanning machine did not trust among the roots host scans found.
	SubjectKeyID      string            `json:"subject_key_id,omitempty"`
	AuthorityKeyID    string            `json:"authority_key_id,omitempty"`
	SHA256Fingerprint string            `json:"sha256_fingerprint"`
	SeenDuring        []string          `json:"seen_during"`
	TrustedBySystem   bool              `json:"trusted_by_system_roots"`
	VerificationError string            `json:"verification_error,omitempty"`
	Chain             []ChainCertReport `json:"chain"`

	// Details is everything else the certificate says, the certificate
	// itself included (see certinfo/details.go).
	Details certinfo.CertificateDetails `json:"details"`
}

// ChainCertReport describes a certificate further up the chain (an
// intermediate or root certificate the server sent, or the root the chain
// leads to in the scanning machine's trust store).
type ChainCertReport struct {
	Subject            string                   `json:"subject"`
	Issuer             string                   `json:"issuer"`
	SerialNumber       string                   `json:"serial_number"`
	NotBefore          time.Time                `json:"not_before"`
	NotAfter           time.Time                `json:"not_after"`
	PublicKey          certinfo.PublicKeyReport `json:"public_key"`
	SignatureAlgorithm string                   `json:"signature_algorithm"`
	// IssuerKey, IssuerFingerprint, IssuerMatch, SubjectKeyID and
	// AuthorityKeyID: see CertificateReport. The issuer is empty for a
	// self-signed root.
	IssuerKey         *certinfo.PublicKeyReport `json:"issuer_key"`
	IssuerFingerprint string                    `json:"issuer_sha256_fingerprint,omitempty"`
	IssuerMatch       string                    `json:"issuer_match,omitempty"`
	SubjectKeyID      string                    `json:"subject_key_id,omitempty"`
	AuthorityKeyID    string                    `json:"authority_key_id,omitempty"`
	// FromTrustStore is true for the root certificate found in the
	// scanning machine's trust store while checking the chain; the
	// server did not send it. Servers rarely send their root, so this is
	// how the root's key is known. Another machine may trust a different
	// root for the same chain.
	FromTrustStore    bool   `json:"from_trust_store"`
	SHA256Fingerprint string `json:"sha256_fingerprint"`

	// Details: see CertificateReport.
	Details certinfo.CertificateDetails `json:"details"`
}

// How a certificate's issuer was found (CertificateReport.IssuerMatch).
const (
	IssuerMatchSignature = "signature checked"
	IssuerMatchName      = "issuer name and key identifier (signature not checked)"
)

// UnansweredPostQuantum starts the problem the QUIC and TLS scans report when
// an offer that decides the answer (an ML-KEM group, or TLS 1.3) got no answer
// though the server answered others. The readiness report looks for it, to
// say "unknown" not "no".
const UnansweredPostQuantum = "no answer to some post-quantum offers"

// UnansweredTLS12 starts the problem the TLS scan reports when the server said
// nothing to the TLS 1.2 offer, though it answered others. It may accept TLS
// 1.2 all the same, so nobody can say that it accepts only post-quantum key
// exchange.
const UnansweredTLS12 = "no answer to the TLS 1.2 offer"

// UnansweredDTLS12 is UnansweredTLS12 in the report of a DTLS server.
const UnansweredDTLS12 = "no answer to the DTLS 1.2 offer"

// UnansweredClassical starts the problem the QUIC scan reports when offers of
// classical groups got no answer. The server may accept them all the same, so if no
// other classical group is accepted, nobody can say that it takes only
// post-quantum ones.
const UnansweredClassical = "no answer to the offers of"
