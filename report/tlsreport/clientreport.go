package tlsreport

// This file defines the shape of a TLS *client* report: what a client
// offered when it connected to clavesight in listening mode (see
// client.go). The server report is in report.go.
//
// A client lists everything it supports in its first message, the
// ClientHello, so this report is simply that message decoded. Everything
// is listed in the client's order of preference, which is the order the
// ClientHello gives.

// ClientReport is the result of reading one TLS client's ClientHello.
type ClientReport struct {
	// ServerNameRequested is the host name the client asked for (Server
	// Name Indication), if it sent one.
	ServerNameRequested string `json:"server_name_requested,omitempty"`

	// ALPNProtocols are the application protocols the client offered,
	// for example "h2" (HTTP/2) and "http/1.1".
	ALPNProtocols []string `json:"alpn_protocols"`

	// ProtocolVersions are the TLS versions the client offered. Supported
	// is always true here; the type is shared with the server report.
	ProtocolVersions []VersionReport `json:"protocol_versions"`

	// CipherSuites are the suites the client offered, TLS 1.3 and older
	// ones together, in the client's order.
	CipherSuites []CipherSuiteReport `json:"cipher_suites"`

	// Groups are the key exchange groups the client offered (the
	// "supported_groups" extension), including any post-quantum ones.
	Groups []GroupReport `json:"groups"`

	// KeyShares are the groups the client sent a public key for straight
	// away (TLS 1.3). These are its first choices; it can still use any
	// group in Groups if the server asks for one.
	KeyShares []KeyShareReport `json:"key_shares"`

	// SignatureSchemes are the schemes the client accepts for the
	// server's handshake signature (the "signature_algorithms"
	// extension).
	SignatureSchemes []SchemeReport `json:"signature_schemes"`

	// CertificateSignatureSchemes are the schemes the client accepts in
	// certificates (the "signature_algorithms_cert" extension). Most
	// clients do not send this list; the handshake list then applies to
	// certificates too.
	CertificateSignatureSchemes []SchemeReport `json:"certificate_signature_schemes"`

	// Signals are markers in the ClientHello that are not algorithms,
	// such as TLS_EMPTY_RENEGOTIATION_INFO_SCSV or GREASE values.
	Signals []string `json:"signals"`

	// Extensions lists every extension the client sent, in order, by name
	// and number. The list is a useful fingerprint of the client software.
	Extensions []string `json:"extensions"`

	// SessionFeatures are what the client asked for besides algorithms:
	// extended master secret, secure renegotiation and so on (see
	// sessionfeatures.go). JSON and CBOM only.
	SessionFeatures ClientSessionFeatures `json:"session_features"`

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

// KeyShareReport describes one public key the client sent for TLS 1.3 key
// exchange.
type KeyShareReport struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// KeyBytes is the size of the public key, in bytes. Post-quantum
	// keys are much bigger: 1216 bytes for X25519MLKEM768, against 32 for
	// x25519.
	KeyBytes int `json:"key_bytes"`
}

// IsTLS13 says whether a cipher suite is a TLS 1.3 suite. Clients offer
// TLS 1.3 suites and older ones in a single list.
func (s CipherSuiteReport) IsTLS13() bool {
	return s.KeyExchange == TLS13KeyExchangeLabel
}
