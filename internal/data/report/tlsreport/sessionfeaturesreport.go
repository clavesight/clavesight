package tlsreport

// The session features of a server and of a client, as reported: see the
// tlsscan package's sessionfeatures.go for what each feature is and how it
// is tested.

// SessionFeatures are the server's session features (see above). A feature
// that could not be tested is left out of the JSON: true and false both mean
// it was tested.
type SessionFeatures struct {
	// TestedWith is the version the TLS 1.2-and-older features were
	// tested with ("TLS 1.2"); empty when the server accepts only TLS 1.3.
	TestedWith string `json:"tested_with,omitempty"`

	ExtendedMasterSecret *bool `json:"extended_master_secret,omitempty"`
	SecureRenegotiation  *bool `json:"secure_renegotiation,omitempty"`

	// EncryptThenMAC is left out when the server has no CBC suites, as
	// it does not apply.
	EncryptThenMAC *bool `json:"encrypt_then_mac,omitempty"`

	// Compression is what the server picked when offered DEFLATE and
	// none: "none" or "DEFLATE".
	Compression    string `json:"compression,omitempty"`
	SessionTickets *bool  `json:"session_tickets,omitempty"`

	// OCSPStapling says whether the server sent an OCSP response with its
	// certificate; OCSPTestedWith is the version of that connection.
	OCSPStapling   *bool  `json:"ocsp_stapling,omitempty"`
	OCSPTestedWith string `json:"ocsp_tested_with,omitempty"`
}

// ClientSessionFeatures are the session features a client offered (see
// above): what its ClientHello asked for.
type ClientSessionFeatures struct {
	ExtendedMasterSecret bool `json:"extended_master_secret"`
	// SecureRenegotiation is offered with the extension or with the
	// TLS_EMPTY_RENEGOTIATION_INFO_SCSV cipher suite value.
	SecureRenegotiation bool `json:"secure_renegotiation"`
	EncryptThenMAC      bool `json:"encrypt_then_mac"`
	SessionTickets      bool `json:"session_tickets"`
	OCSPStapling        bool `json:"ocsp_stapling"`
	// Compression lists the compression methods offered, in order:
	// "none", "DEFLATE".
	Compression []string `json:"compression"`
}
