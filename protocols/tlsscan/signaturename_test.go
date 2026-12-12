package tlsscan

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

// TestSignatureAlgorithmName checks that a signature algorithm Go does not
// know is named, never "0": MD2 with RSA, on a real 1996 VeriSign root
// still in Java's trust store, and a made-up one by its OID.
func TestSignatureAlgorithmName(t *testing.T) {
	data, err := os.ReadFile("testdata/verisign-class3-md2.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := SignatureAlgorithmName(root); got != "MD2-RSA" {
		t.Errorf("VeriSign root: got %q, want MD2-RSA", got)
	}

	// A certificate Go knows: unchanged.
	key := newTestKey(t, elliptic.P256())
	known := issue(t, "known.test", key, false, nil, nil)
	if got := SignatureAlgorithmName(known); got != "ECDSA-SHA256" {
		t.Errorf("ordinary certificate: got %q, want ECDSA-SHA256", got)
	}

	// The same certificate with ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
	// changed, both inside and outside, to 1.2.840.10045.4.3.127, which
	// nobody uses. The signature no longer matches, but it is not checked.
	ecdsaSHA256 := []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}
	madeUp := []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x7F}
	raw := bytes.ReplaceAll(known.Raw, ecdsaSHA256, madeUp)
	strange, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := SignatureAlgorithmName(strange); got != "unknown signature algorithm 1.2.840.10045.4.3.127" {
		t.Errorf("made-up algorithm: got %q", got)
	}
}
