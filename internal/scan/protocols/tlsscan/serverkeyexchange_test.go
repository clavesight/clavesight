package tlsscan

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// The key exchange of the pre-shared key suites starts with an identity
// hint, and is not signed.
func TestParseServerKeyExchangePSK(t *testing.T) {
	// "hi" as the hint, then a named curve (3), P-256 (23), a 3-byte point.
	ecdhe := []byte{0, 2, 'h', 'i', 3, 0, 23, 3, 4, 1, 2}
	details, err := parseServerKeyExchange(ecdhe, "ECDHE_PSK", tlsreport.VersionTLS12)
	if err != nil || details.Curve != 23 || details.SignatureScheme != 0 {
		t.Errorf("ECDHE_PSK: %+v %v", details, err)
	}

	// No hint, then p (2 bytes, 0x0101 = 257 bits), g, and the public value.
	dhe := []byte{0, 0, 0, 2, 1, 1, 0, 1, 2, 0, 1, 7}
	details, err = parseServerKeyExchange(dhe, "DHE_PSK", tlsreport.VersionTLS12)
	if err != nil || details.DHPrimeBits != 9 {
		t.Errorf("DHE_PSK: %+v %v", details, err)
	}

	// A message cut short is an error, not a wrong answer.
	if _, err := parseServerKeyExchange(ecdhe[:5], "ECDHE_PSK", tlsreport.VersionTLS12); err == nil {
		t.Error("a cut-short message was accepted")
	}
}
