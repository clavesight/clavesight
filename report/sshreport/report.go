package sshreport

// This file defines the shape of the SSH scan results. The structures here
// are turned straight into JSON: the `json:"..."` tags give each field its
// JSON name.

// Report is the result of scanning one SSH server.
type Report struct {
	// ServerBanner is the text line the server introduced itself with,
	// for example "SSH-2.0-OpenSSH_9.9". It usually names the software.
	ServerBanner string `json:"server_banner"`

	// KeyExchange lists the key exchange algorithms the server offers, in
	// its order of preference.
	KeyExchange []AlgorithmReport `json:"key_exchange"`

	// HostKeyAlgorithms lists the signature algorithms the server offers
	// for proving its identity, in its order of preference.
	HostKeyAlgorithms []AlgorithmReport `json:"host_key_algorithms"`

	// ExtensionMarkers lists protocol features the server signals in its
	// key exchange list (these are not algorithms).
	ExtensionMarkers []AlgorithmReport `json:"extension_markers"`

	// Encryption, MAC and Compression list the ciphers, message
	// authentication codes and compression methods the server offers, in
	// its order of preference (see symmetric.go).
	Encryption  []AlgorithmReport `json:"encryption"`
	MAC         []AlgorithmReport `json:"mac"`
	Compression []AlgorithmReport `json:"compression"`

	// HostKeys describes each distinct host key the server holds.
	HostKeys []HostKeyReport `json:"host_keys"`

	// Compliant summarises everything the security policy classified as
	// recommended or acceptable, grouped in the same way as NonCompliant.
	Compliant []string `json:"compliant"`
	// NonCompliant summarises everything classified as non-compliant by
	// the security policy; NotCoveredByPolicy lists anything the policy
	// does not cover.
	NonCompliant       []string `json:"non_compliant"`
	NotCoveredByPolicy []string `json:"not_covered_by_policy"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`
}

// AlgorithmReport describes one SSH algorithm name.
type AlgorithmReport struct {
	Name        string `json:"name"`
	Type        string `json:"type,omitempty"`
	Description string `json:"description,omitempty"`

	// Direction is set for a cipher, MAC or compression method offered in
	// one direction only: "client to server only" or "server to client
	// only". Empty means both, which is almost always the case.
	Direction string `json:"direction,omitempty"`

	// Primitives are the building blocks this is made of; Classification
	// and Reason are filled in from the security policy. Extension
	// markers are not algorithms, so they are not classified.
	Primitives     []string `json:"primitives,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// HostKeyReport describes one of the server's host keys.
type HostKeyReport struct {
	// KeyType is the SSH name of the key type, for example "ssh-rsa".
	KeyType   string `json:"key_type"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`

	// Classification and Reason are filled in from the security policy.
	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`

	// SHA256Fingerprint is in the same form "ssh-keygen -l" shows.
	SHA256Fingerprint string `json:"sha256_fingerprint"`

	// UsedFor lists the host key algorithms that gave us this key. One
	// RSA key, for example, serves rsa-sha2-256, rsa-sha2-512 and ssh-rsa.
	UsedFor []string `json:"used_for"`

	// Certificate is filled in when the server presented an OpenSSH
	// certificate rather than a plain key.
	Certificate *CertificateReport `json:"certificate,omitempty"`
}

// CertificateReport describes an OpenSSH host certificate.
type CertificateReport struct {
	KeyID               string   `json:"key_id"`
	Serial              uint64   `json:"serial"`
	ValidPrincipals     []string `json:"valid_principals"`
	ValidAfter          string   `json:"valid_after"`
	ValidBefore         string   `json:"valid_before"`
	SigningKeyType      string   `json:"signing_key_type"`
	SigningKeyAlgorithm string   `json:"signing_key_algorithm"`
	SigningKeyBits      int      `json:"signing_key_bits,omitempty"`
	SigningKeyCurve     string   `json:"signing_key_curve,omitempty"`
	SigningKeySHA256    string   `json:"signing_key_sha256_fingerprint"`
	// SigningKeyClassification and SigningKeyReason are filled in from
	// the security policy, for the certificate authority's key.
	SigningKeyClassification string `json:"signing_key_classification,omitempty"`
	SigningKeyReason         string `json:"signing_key_reason,omitempty"`
}
