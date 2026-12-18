package vncreport

import "github.com/clavesight/clavesight/internal/data/report/scalar"

// Report is the result of scanning one VNC server. If it offers TLS, the TLS
// results are reported separately (see netreport.Server).
type Report struct {
	ProtocolVersion string `json:"protocol_version"`
	// Offered names the security types as the server listed them.
	Offered       string       `json:"offered"`
	SecurityTypes []TypeReport `json:"security_types"`

	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Incomplete says why this scan did not finish (package coverage); it is
	// gathered into the server report's Coverage.
	Incomplete []string `json:"-"`
}

// TypeReport describes one security type, or one VeNCrypt subtype.
type TypeReport struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Subtype bool   `json:"vencrypt_subtype"`
	// KeyBits is the size of the server's RSA key, or of Apple's
	// Diffie-Hellman group. The scanner adds that size to Primitives.
	KeyBits    scalar.Bits `json:"key_bits"`
	Primitives []string    `json:"primitives"`
}
