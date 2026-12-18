package tlsscan

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestSessionFeaturesTLS12 scans Go's TLS server limited to TLS 1.2, with
// CBC suites, session tickets and a stapled OCSP response. Go's server
// does extended master secret and secure renegotiation, but not
// encrypt-then-MAC or compression.
func TestSessionFeaturesTLS12(t *testing.T) {
	config := testServerConfig(t)
	config.MaxVersion = tls.VersionTLS12
	config.CipherSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	}
	for i := range config.Certificates {
		config.Certificates[i].OCSPStaple = []byte{0x30, 0x03, 0x0A, 0x01, 0x00} // only needs to be there
	}
	port := startTestServer(t, config)

	s := &Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}
	f := s.Scan().SessionFeatures
	if f == nil {
		t.Fatal("no session features")
	}
	if f.TestedWith != "TLS 1.2" || f.OCSPTestedWith != "TLS 1.2" {
		t.Errorf("tested with %q and %q, want TLS 1.2 for both", f.TestedWith, f.OCSPTestedWith)
	}
	check := func(what string, got *bool, want bool) {
		t.Helper()
		if got == nil || *got != want {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	check("extended master secret", f.ExtendedMasterSecret, true)
	check("secure renegotiation", f.SecureRenegotiation, true)
	check("encrypt-then-MAC", f.EncryptThenMAC, false)
	check("session tickets", f.SessionTickets, true)
	check("OCSP stapling", f.OCSPStapling, true)
	if f.Compression != "none" {
		t.Errorf("compression = %q, want none", f.Compression)
	}
}

// TestSessionFeaturesTLS13Only checks that a TLS 1.3-only server gets only
// OCSP stapling, as the rest belongs to older versions.
func TestSessionFeaturesTLS13Only(t *testing.T) {
	config := testServerConfig(t)
	config.MinVersion = tls.VersionTLS13
	port := startTestServer(t, config)

	s := &Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}
	f := s.Scan().SessionFeatures
	if f == nil {
		t.Fatal("no session features")
	}
	if f.TestedWith != "" || f.ExtendedMasterSecret != nil || f.SessionTickets != nil || f.Compression != "" {
		t.Errorf("TLS 1.2 features reported for a TLS 1.3-only server: %+v", f)
	}
	if f.OCSPStapling == nil || *f.OCSPStapling || f.OCSPTestedWith != "TLS 1.3" {
		t.Errorf("OCSP stapling = %v with %q, want false with TLS 1.3", f.OCSPStapling, f.OCSPTestedWith)
	}
}

// TestClientHelloSessionFeatures checks that the session features probe
// asks for DEFLATE, session tickets and encrypt-then-MAC, and ordinary
// probes do not.
func TestClientHelloSessionFeatures(t *testing.T) {
	options := clientHelloOptions{Version: tlsreport.VersionTLS12, CipherSuites: []uint16{0xC013}}
	plain := buildClientHello(options)
	options.SessionFeatures = true
	asking := buildClientHello(options)

	report := &tlsreport.ClientReport{}
	if err := parseClientHello(plain[9:], report); err != nil {
		t.Fatal(err)
	}
	if report.SessionFeatures.SessionTickets || report.SessionFeatures.EncryptThenMAC || len(report.SessionFeatures.Compression) != 1 {
		t.Errorf("ordinary probe asks for %+v", report.SessionFeatures)
	}
	report = &tlsreport.ClientReport{}
	if err := parseClientHello(asking[9:], report); err != nil {
		t.Fatal(err)
	}
	f := report.SessionFeatures
	if !f.SessionTickets || !f.EncryptThenMAC || !f.ExtendedMasterSecret || !f.SecureRenegotiation ||
		len(f.Compression) != 2 || f.Compression[0] != "DEFLATE" {
		t.Errorf("session features probe asks for %+v", f)
	}
}
