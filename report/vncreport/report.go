package vncreport

// Report is the result of scanning one VNC server. If it offers TLS, the TLS
// results are reported separately (see netreport.Server).
type Report struct {
	ProtocolVersion string `json:"protocol_version"`
	// Offered names the security types as the server listed them.
	Offered       string       `json:"offered"`
	SecurityTypes []TypeReport `json:"security_types"`

	// Compliant summarises everything the security policy classified as
	// recommended or acceptable, grouped in the same way as NonCompliant.
	Compliant          []string `json:"compliant"`
	NonCompliant       []string `json:"non_compliant"`
	NotCoveredByPolicy []string `json:"not_covered_by_policy"`
	Notes              []string `json:"notes"`
	Problems           []string `json:"problems"`
}

// TypeReport describes one security type, or one VeNCrypt subtype.
type TypeReport struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Subtype bool   `json:"vencrypt_subtype,omitempty"`
	// KeyBits is the size of the server's RSA key, or of Apple's
	// Diffie-Hellman group.
	KeyBits        int      `json:"key_bits,omitempty"`
	Primitives     []string `json:"primitives,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}
