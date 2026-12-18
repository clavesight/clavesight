package certinfo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// selfSigned makes a self-signed certificate with a new ECDSA P-256 key.
func selfSigned(t *testing.T) *x509.Certificate {
	t.Helper()
	var key crypto.Signer
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "known.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// TestDescribeRSAPSSKey checks that an RSA key marked for RSA-PSS
// signatures only, which Go's certificate reader leaves unread, is
// reported as an RSA key of its real size, and that a key type nothing
// knows is named by its number rather than Go's "0".
func TestDescribeRSAPSSKey(t *testing.T) {
	// The key block as a certificate holds it: the key type, then the key
	// (modulus and exponent) as a bit string.
	keyBlock := func(oid asn1.ObjectIdentifier) []byte {
		modulus := new(big.Int).Lsh(big.NewInt(1), 3071) // a 3072-bit number
		key, err := asn1.Marshal(struct {
			Modulus  *big.Int
			Exponent int
		}{modulus, 65537})
		if err != nil {
			t.Fatal(err)
		}
		var info subjectPublicKeyInfo
		info.Algorithm.Algorithm = oid
		info.Algorithm.Parameters = asn1.NullRawValue
		info.PublicKey = asn1.BitString{Bytes: key, BitLength: len(key) * 8}
		raw, err := asn1.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	pss := &x509.Certificate{RawSubjectPublicKeyInfo: keyBlock(oidRSAPSS)}
	if got := DescribePublicKey(pss); got.Algorithm != "RSA" || got.Bits != 3072 {
		t.Errorf("RSA-PSS key: got %+v, want RSA 3072", got)
	}
	strange := &x509.Certificate{RawSubjectPublicKeyInfo: keyBlock(asn1.ObjectIdentifier{1, 2, 3, 4})}
	if got := DescribePublicKey(strange); got.Algorithm != "unknown key type 1.2.3.4" {
		t.Errorf("unknown key: got %q, want %q", got.Algorithm, "unknown key type 1.2.3.4")
	}
}
