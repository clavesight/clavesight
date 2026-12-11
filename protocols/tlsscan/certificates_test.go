package tlsscan

// These tests check what is worked out about a certificate chain: the
// root found in the trust store, and the key that signed each certificate.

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

// newTestKey makes an ECDSA key on the given curve.
func newTestKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// issue makes a certificate for name with key, signed by the issuer (or
// by itself if issuer is nil).
func issue(t *testing.T, name string, key crypto.Signer, isCA bool, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		template.DNSNames = []string{name}
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if issuer == nil {
		issuer, issuerKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// TestChainRootAndIssuerKeys: a server sends its certificate (P-256 key)
// and an intermediate (P-256 key), but not the root (P-384 key), which is
// in the trust store. The report should add the root, marked as coming
// from the trust store, and give each certificate the key that signed it.
func TestChainRootAndIssuerKeys(t *testing.T) {
	rootKey, intermediateKey, leafKey := newTestKey(t, elliptic.P384()), newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256())
	root := issue(t, "Test Root", rootKey, true, nil, nil)
	intermediate := issue(t, "Test Intermediate", intermediateKey, true, root, rootKey)
	leaf := issue(t, "www.test", leafKey, false, intermediate, intermediateKey)

	trustStore = x509.NewCertPool()
	trustStore.AddCert(root)
	defer func() { trustStore = nil }()

	collection := newCertificateCollection()
	collection.add([]*x509.Certificate{leaf, intermediate}, "test")

	// The host name does not match: the certificate is not trusted, but
	// the root is still found.
	for _, hostName := range []string{"www.test", "other.test"} {
		reports := collection.reports(hostName)
		if len(reports) != 1 {
			t.Fatalf("got %d reports", len(reports))
		}
		report := reports[0]
		if report.TrustedBySystem != (hostName == "www.test") {
			t.Errorf("%s: trusted = %v (%s)", hostName, report.TrustedBySystem, report.VerificationError)
		}
		if report.IssuerKey == nil || report.IssuerKey.Curve != "P-256" {
			t.Errorf("%s: server certificate's issuer key = %+v, want P-256", hostName, report.IssuerKey)
		}
		if len(report.Chain) != 2 {
			t.Fatalf("%s: chain = %+v, want the intermediate and the root", hostName, report.Chain)
		}
		sent, added := report.Chain[0], report.Chain[1]
		if sent.FromTrustStore || sent.IssuerKey == nil || sent.IssuerKey.Curve != "P-384" {
			t.Errorf("%s: intermediate = %+v, want sent by the server, signed by a P-384 key", hostName, sent)
		}
		if !added.FromTrustStore || added.Subject != "CN=Test Root" || added.PublicKey.Curve != "P-384" || added.IssuerKey != nil {
			t.Errorf("%s: root = %+v, want from the trust store, P-384, no issuer key (self-signed)", hostName, added)
		}

		// Each certificate names its issuer by fingerprint, found by its
		// signature, and carries its key identifiers.
		if report.IssuerFingerprint != sent.SHA256Fingerprint || report.IssuerMatch != IssuerMatchSignature ||
			sent.IssuerFingerprint != added.SHA256Fingerprint || sent.IssuerMatch != IssuerMatchSignature ||
			added.IssuerFingerprint != "" || added.IssuerMatch != "" {
			t.Errorf("%s: issuers: leaf %s (%s), intermediate %s (%s), root %q", hostName,
				report.IssuerFingerprint, report.IssuerMatch, sent.IssuerFingerprint, sent.IssuerMatch, added.IssuerFingerprint)
		}
		if report.AuthorityKeyID == "" || report.AuthorityKeyID != sent.SubjectKeyID || sent.AuthorityKeyID != added.SubjectKeyID {
			t.Errorf("%s: key identifiers: leaf AKI %s, intermediate SKI %s AKI %s, root SKI %s", hostName,
				report.AuthorityKeyID, sent.SubjectKeyID, sent.AuthorityKeyID, added.SubjectKeyID)
		}
	}
}

// TestChainRootNotTrusted: with a root that is not in the trust store,
// nothing is added and the server certificate's issuer is still known
// from the intermediate.
func TestChainRootNotTrusted(t *testing.T) {
	rootKey, intermediateKey, leafKey := newTestKey(t, elliptic.P384()), newTestKey(t, elliptic.P256()), newTestKey(t, elliptic.P256())
	root := issue(t, "Test Root", rootKey, true, nil, nil)
	intermediate := issue(t, "Test Intermediate", intermediateKey, true, root, rootKey)
	leaf := issue(t, "www.test", leafKey, false, intermediate, intermediateKey)

	trustStore = x509.NewCertPool() // empty
	defer func() { trustStore = nil }()

	collection := newCertificateCollection()
	collection.add([]*x509.Certificate{leaf, intermediate}, "test")
	report := collection.reports("www.test")[0]
	if report.TrustedBySystem || len(report.Chain) != 1 {
		t.Errorf("trusted = %v, chain = %+v; want untrusted, intermediate only", report.TrustedBySystem, report.Chain)
	}
	if report.IssuerKey == nil || report.IssuerKey.Curve != "P-256" {
		t.Errorf("issuer key = %+v, want P-256", report.IssuerKey)
	}
	if report.Chain[0].IssuerKey != nil {
		t.Errorf("intermediate's issuer key = %+v, want unknown (root not found)", report.Chain[0].IssuerKey)
	}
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
