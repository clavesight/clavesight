package ikereport

// This file defines the shape of the IKE scan results. The structures here
// are turned straight into JSON: the `json:"..."` tags give each field its
// JSON name.

// Report is the result of scanning one IKE (IPsec VPN) server.
type Report struct {
	// IKEv2Supported is true if the server answered in IKEv2 and did not
	// refuse everything offered.
	IKEv2Supported bool `json:"ikev2_supported"`

	// IKEv2Refused is true if the server answered in IKEv2 but accepted
	// nothing. A server set up for IKEv1 only answers like this.
	IKEv2Refused bool `json:"ikev2_refused,omitempty"`

	// IKEv1 says whether the server also (or only) speaks the deprecated
	// IKEv1, and IKEv1Detected is true if it does. The security policy
	// decides how that is classified.
	IKEv1         string `json:"ikev1"`
	IKEv1Detected bool   `json:"ikev1_detected"`
	IKEv1Class    string `json:"ikev1_classification,omitempty"`
	IKEv1Reason   string `json:"ikev1_reason,omitempty"`

	// Compliant summarises everything the security policy classified as
	// recommended or acceptable, grouped in the same way as NonCompliant.
	Compliant []string `json:"compliant"`
	// NonCompliant summarises everything classified as non-compliant by
	// the security policy; NotCoveredByPolicy lists anything the policy
	// does not cover.
	NonCompliant       []string `json:"non_compliant"`
	NotCoveredByPolicy []string `json:"not_covered_by_policy"`

	// The algorithms the server accepts, each with its classification.
	KeyExchange            []AlgorithmReport `json:"key_exchange"`
	PostQuantumKeyExchange []AlgorithmReport `json:"post_quantum_key_exchange"`
	Encryption             []AlgorithmReport `json:"encryption"`
	PRF                    []AlgorithmReport `json:"prf"`
	Integrity              []AlgorithmReport `json:"integrity"`

	// SignatureHashes are the hashes the server says it supports for
	// signature (certificate) authentication.
	SignatureHashes []AlgorithmReport `json:"signature_hashes"`

	// CertificateRequested is true if the server asked for a certificate,
	// which suggests it offers certificate authentication.
	CertificateRequested bool `json:"certificate_requested"`

	// CertificateAuthoritiesRequested counts the CAs the server named.
	CertificateAuthoritiesRequested int `json:"certificate_authorities_requested"`

	// ServerChoice is what the server picked when offered everything.
	ServerChoice *ServerChoiceReport `json:"server_choice,omitempty"`

	// Features lists protocol features the server announced.
	Features []string `json:"features"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`
}

// AlgorithmReport describes one accepted algorithm.
type AlgorithmReport struct {
	Name    string `json:"name"`
	ID      int    `json:"id"`
	KeyBits int    `json:"key_bits,omitempty"`

	// Primitives are the building blocks this is made of; Classification
	// and Reason are filled in from the security policy.
	Primitives     []string `json:"primitives,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// ServerChoiceReport is the server's own pick from a full offer.
type ServerChoiceReport struct {
	Encryption  string `json:"encryption"`
	PRF         string `json:"prf"`
	Integrity   string `json:"integrity,omitempty"`
	KeyExchange string `json:"key_exchange"`
}
