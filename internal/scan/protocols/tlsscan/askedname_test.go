package tlsscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

// TestCertificateForTheNameAskedFor: the certificate is checked against the
// name the server was asked for, as a client would, whatever it was reached by.
func TestCertificateForTheNameAskedFor(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := makeCertificate(t, key, "www.test")
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	trustStore = x509.NewCertPool()
	trustStore.AddCert(parsed)
	defer func() { trustStore = nil }()
	port := startTestServer(t, &tls.Config{Certificates: []tls.Certificate{certificate}})

	for _, c := range []struct {
		host, serverName string
		sent             string
		trusted          bool
	}{
		{"www.test", "", "www.test", true},
		{"other.test", "", "other.test", false},
		{"192.0.2.1", "", "", true}, // no name to check
		{"192.0.2.1", "www.test", "www.test", true},
		{"192.0.2.1", "other.test", "other.test", false},
		{"loadbalancer.test", "www.test", "www.test", true},
		{"www.test", "other.test", "other.test", false},
		{"www.test.", "", "www.test", true}, // a full DNS name
		{"192.0.2.1", "www.test.", "www.test", true},
		{"fe80::1%eth0", "", "", true},
	} {
		report := (&Scanner{Address: "127.0.0.1:" + port, Host: c.host, ServerName: c.serverName, Timeout: 2 * time.Second}).Scan()
		if len(report.Certificates) != 1 {
			t.Fatalf("%+v: %d certificates, problems %q", c, len(report.Certificates), report.Problems)
		}
		got := report.Certificates[0]
		if report.ServerNameSent != c.sent || got.TrustedBySystem != c.trusted || strings.Contains(got.VerificationError, "www.test") == c.trusted {
			t.Errorf("%+v: sent %q, trusted %v (%s)", c, report.ServerNameSent, got.TrustedBySystem, got.VerificationError)
		}
	}
}
