package ikereport

// This file defines the shape of an IKE *client* report: what a VPN client
// (an IKE "initiator") offered when it connected to clavesight in
// listening mode (see client.go). The server report is in report.go.

// ClientReport is the result of reading one IKE client's first message.
type ClientReport struct {
	// Version is "IKEv2" or "IKEv1".
	Version string `json:"version"`

	// Proposals are the client's offers, in its order of preference. In
	// IKEv2 each proposal lists one or more algorithms of each type, and
	// the server picks one of each from a single proposal.
	Proposals []ClientProposal `json:"proposals"`

	// KeyExchangeSent is the group the client sent a public key for
	// straight away: its first choice. (IKEv2, and IKEv1 Aggressive Mode.)
	KeyExchangeSent  *AlgorithmReport `json:"key_exchange_sent,omitempty"`
	KeyExchangeBytes int              `json:"key_exchange_bytes,omitempty"`

	// SignatureHashes are the hashes the client supports for signature
	// (certificate) authentication (RFC 7427).
	SignatureHashes []AlgorithmReport `json:"signature_hashes"`

	// IKEv1Transforms lists an IKEv1 client's offers, one line each
	// ("AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048"). IKEv1 as
	// a whole is classified (IKEv1Class), not each offer.
	IKEv1Transforms []string `json:"ikev1_transforms,omitempty"`
	IKEv1Mode       string   `json:"ikev1_mode,omitempty"`
	IKEv1Class      string   `json:"ikev1_classification,omitempty"`
	IKEv1Reason     string   `json:"ikev1_reason,omitempty"`

	// Features lists protocol features the client announced, and
	// VendorIDs the vendor ID payloads it sent (named where known).
	Features  []string `json:"features"`
	VendorIDs []string `json:"vendor_ids"`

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

// ClientProposal is one IKEv2 proposal from a client.
type ClientProposal struct {
	Number      int               `json:"number"`
	Encryption  []AlgorithmReport `json:"encryption"`
	PRF         []AlgorithmReport `json:"prf"`
	Integrity   []AlgorithmReport `json:"integrity"`
	KeyExchange []AlgorithmReport `json:"key_exchange"`

	// AdditionalKeyExchanges are the extra key exchange rounds (RFC 9370),
	// which is how IKEv2 adds post-quantum ML-KEM.
	AdditionalKeyExchanges []AdditionalKeyExchange `json:"additional_key_exchanges"`
}

// AdditionalKeyExchange is one extra key exchange round (transform types 6
// to 12, "ADDKE1" to "ADDKE7").
type AdditionalKeyExchange struct {
	Round      int               `json:"round"`
	Algorithms []AlgorithmReport `json:"algorithms"`
	// Optional is true if the client also offered "none" for this round,
	// meaning it will go ahead without it if the server prefers.
	Optional bool `json:"optional"`
}
