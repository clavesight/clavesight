package certinfo

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"slices"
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
	known := selfSigned(t)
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

// TestSLHDSA checks that SLH-DSA, which Go cannot read, is named from its
// OID: a root with an SLH-DSA-SHA2-128s key that signs itself, and an
// ML-DSA-65 certificate it signed (both made with OpenSSL 3.5).
func TestSLHDSA(t *testing.T) {
	read := func(name string) *x509.Certificate {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	root := read("slh-dsa-root.pem")
	if key := DescribePublicKey(root); key.Algorithm != "SLH-DSA-SHA2-128s" {
		t.Errorf("root's key: %+v", key)
	}
	if name := SignatureAlgorithmName(root); name != "SLH-DSA-SHA2-128s" {
		t.Errorf("root's signature: %q", name)
	}
	leaf := read("signed-by-slh-dsa.pem")
	if key := DescribePublicKey(leaf); key.Algorithm != "ML-DSA-65" {
		t.Errorf("leaf's key: %+v", key)
	}
	if name := SignatureAlgorithmName(leaf); name != "SLH-DSA-SHA2-128s" {
		t.Errorf("leaf's signature: %q", name)
	}
	if len(SLHDSAByOID) != 12 {
		t.Errorf("%d parameter sets", len(SLHDSAByOID))
	}
}

// TestEd448 checks that Ed448, which Go cannot read either, is named, in a
// certificate that signs itself (made with OpenSSL 3.5).
func TestEd448(t *testing.T) {
	data, err := os.ReadFile("testdata/ed448.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := DescribePublicKey(certificate)
	if key.Algorithm != "Ed448" || key.Text() != "Ed448" {
		t.Errorf("key: %+v (%q)", key, key.Text())
	}
	name := SignatureAlgorithmName(certificate)
	if name != "Ed448" || !slices.Equal(CertificateSignaturePrimitives(name), []string{"Ed448"}) {
		t.Errorf("signature: %q, %q", name, CertificateSignaturePrimitives(name))
	}
}

// TestSignatureWords: each of Go's names for a signature gives the primitives
// the policy judges and the words a report uses.
func TestSignatureWords(t *testing.T) {
	for _, c := range []struct {
		name, words string
		primitives  []string
	}{
		{"MD2-RSA", "RSA with MD2", []string{"RSA", "PKCS1-v1.5", "MD2"}},
		{"MD5-RSA", "RSA with MD5", []string{"RSA", "PKCS1-v1.5", "MD5"}},
		{"SHA1-RSA", "RSA with SHA-1", []string{"RSA", "PKCS1-v1.5", "SHA-1"}},
		{"SHA256-RSA", "RSA with SHA-256", []string{"RSA", "PKCS1-v1.5", "SHA-256"}},
		{"SHA384-RSAPSS", "RSA-PSS with SHA-384", []string{"RSA", "RSA-PSS", "SHA-384"}},
		{"DSA-SHA256", "DSA with SHA-256", []string{"DSA", "SHA-256"}},
		{"ECDSA-SHA384", "ECDSA with SHA-384", []string{"ECDSA", "SHA-384"}},
		{"ECDSA-SHA512", "ECDSA with SHA-512", []string{"ECDSA", "SHA-512"}},
		{"Ed25519", "Ed25519", []string{"Ed25519"}},
		{"ML-DSA-65", "ML-DSA-65", []string{"ML-DSA-65"}},
		{"DSA", "DSA", nil}, // no hash
		{"SHA3-256", "SHA3-256", nil},
		{"unknown signature algorithm 1.2.3", "unknown signature algorithm 1.2.3", nil},
	} {
		if got := CertificateSignaturePrimitives(c.name); !slices.Equal(got, c.primitives) {
			t.Errorf("%s: primitives %q, want %q", c.name, got, c.primitives)
		}
		if got := SignatureName(c.name); got != c.words {
			t.Errorf("%s: words %q, want %q", c.name, got, c.words)
		}
	}
	for _, c := range []struct {
		signature string
		issuer    *PublicKeyReport
		want      string
	}{
		{"SHA256-RSA", nil, "RSA with SHA-256"},
		{"SHA256-RSA", &PublicKeyReport{Algorithm: "RSA", Bits: 4096}, "RSA with SHA-256 by RSA 4096 bits"},
		{"ML-DSA-65", &PublicKeyReport{Algorithm: "ML-DSA-65"}, "ML-DSA-65"}, // the key says no more
	} {
		if got := SignatureText(c.signature, c.issuer); got != c.want {
			t.Errorf("%s: %q, want %q", c.signature, got, c.want)
		}
	}
	for _, c := range []struct {
		algorithm string
		bits      int
		curve     string
		want      string
	}{
		{"RSA", 2048, "", "RSA-2048"}, {"ECDSA", 256, "P-256", "ECDSA-P-256"}, {"ECDSA", 0, "", "ECDSA"}, {"Ed25519", 256, "", "Ed25519"},
	} {
		if got := KeyAlgorithmName(c.algorithm, c.bits, c.curve); got != c.want {
			t.Errorf("%s: %q, want %q", c.algorithm, got, c.want)
		}
	}
}
