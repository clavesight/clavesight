package tlsscan

// These tests start a small TLS server on this computer, using Go's own
// crypto/tls, and scan it. The server has two certificates (one RSA, one
// ECDSA), so we can check that the scanner finds both.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
)

// startTestServer starts a TLS server on a free local port and returns its
// port. The server stops when the test ends.
func startTestServer(t *testing.T, config *tls.Config) string {
	t.Helper()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return // the listener was closed
			}
			go func() {
				// Run the handshake, then hang up. The scanner
				// never gets further than the handshake.
				_ = conn.(*tls.Conn).Handshake()
				conn.Close()
			}()
		}
	}()

	_, port, _ := net.SplitHostPort(listener.Addr().String())
	return port
}

// makeCertificate creates a self-signed certificate for the given key.
func makeCertificate(t testing.TB, key crypto.Signer, name string) tls.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// testServerConfig returns a server setup with an ECDSA P-256 and an RSA
// 2048-bit certificate, accepting TLS 1.2 and 1.3.
func testServerConfig(t testing.TB) *tls.Config {
	t.Helper()

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{
			makeCertificate(t, ecdsaKey, "ecdsa.test"),
			makeCertificate(t, rsaKey, "rsa.test"),
		},
		MinVersion: tls.VersionTLS12,
	}
}

func TestScanFindsCapabilities(t *testing.T) {
	port := startTestServer(t, testServerConfig(t))

	s := &Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}
	report := s.Scan()

	// Versions: TLS 1.2 and 1.3 only.
	wantVersions := map[string]bool{"TLS 1.0": false, "TLS 1.1": false, "TLS 1.2": true, "TLS 1.3": true}
	for _, version := range report.ProtocolVersions {
		if version.Supported != wantVersions[version.Version] {
			t.Errorf("%s supported = %v, want %v", version.Version, version.Supported, wantVersions[version.Version])
		}
	}

	// Go's server supports these TLS 1.3 groups, including post-quantum.
	checkNames(t, "TLS 1.3 groups", groupNames(report.KeyExchange.TLS13Groups),
		[]string{"X25519MLKEM768", "x25519", "secp256r1 (P-256)", "secp384r1 (P-384)"},
		[]string{"x448", "ffdhe2048"})

	checkNames(t, "TLS 1.2 curves", groupNames(report.KeyExchange.LegacyECDHECurves),
		[]string{"x25519", "secp256r1 (P-256)"},
		[]string{"x448", "secp256k1"})

	// With both an ECDSA P-256 and an RSA key, both kinds of signature
	// should be found.
	checkNames(t, "TLS 1.3 signature schemes", schemeNames(report.SignatureSchemes.TLS13),
		[]string{"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"},
		[]string{"ed25519", "ecdsa_secp384r1_sha384", "rsa_pkcs1_sha256"})

	// In TLS 1.2 the curve comes from the key (P-256 here), not from the
	// scheme's name, so Go's server signs with all three ECDSA schemes.
	checkNames(t, "TLS 1.2 signature schemes", schemeNames(report.SignatureSchemes.TLS12),
		[]string{"ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-256 key)", "ecdsa_secp384r1_sha384 (TLS 1.2: ECDSA with SHA-384, using the server's P-256 key)", "rsa_pss_rsae_sha256", "rsa_pkcs1_sha256"},
		[]string{"ecdsa_secp256r1_sha256", "ed25519", "dsa_sha256 (legacy)"})

	// Cipher suites: TLS 1.3 and TLS 1.2 (ECDHE suites) should be listed,
	// the newest version first.
	if len(report.CipherSuites) != 2 || report.CipherSuites[0].Version != "TLS 1.3" || report.CipherSuites[1].Version != "TLS 1.2" {
		t.Fatalf("cipher suite listings = %+v, want TLS 1.3 then TLS 1.2", report.CipherSuites)
	}
	suites := []string{}
	for _, suite := range report.CipherSuites[1].Suites {
		suites = append(suites, suite.Name)
	}
	checkNames(t, "TLS 1.2 cipher suites", suites,
		[]string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
		[]string{"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"})

	// Go's server supports the three main TLS 1.3 suites, but not CCM.
	tls13Suites := []string{}
	for _, suite := range report.CipherSuites[0].Suites {
		tls13Suites = append(tls13Suites, suite.Name)
		if suite.KeyExchange != tlsreport.TLS13KeyExchangeLabel || suite.Authentication != tlsreport.TLS13AuthenticationLabel {
			t.Errorf("TLS 1.3 suite %s has labels %q / %q", suite.Name, suite.KeyExchange, suite.Authentication)
		}
	}
	checkNames(t, "TLS 1.3 cipher suites", tls13Suites,
		[]string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"},
		[]string{"TLS_AES_128_CCM_SHA256"})

	// Both certificates should have been found.
	keyTypes := map[string]bool{}
	for _, certificate := range report.Certificates {
		keyTypes[certificate.PublicKey.Algorithm] = true
		if certificate.TrustedBySystem {
			t.Errorf("self-signed certificate %q reported as trusted", certificate.Subject)
		}
	}
	if !keyTypes["RSA"] || !keyTypes["ECDSA"] {
		t.Errorf("certificate key types = %v, want RSA and ECDSA", keyTypes)
	}
}

// checkNames checks that every name in "want" is in "got", and no name in
// "notWant" is.
func checkNames(t *testing.T, what string, got, want, notWant []string) {
	t.Helper()
	found := map[string]bool{}
	for _, name := range got {
		found[name] = true
	}
	for _, name := range want {
		if !found[name] {
			t.Errorf("%s: %q missing (got %v)", what, name, got)
		}
	}
	for _, name := range notWant {
		if found[name] {
			t.Errorf("%s: %q should not be there (got %v)", what, name, got)
		}
	}
}

func groupNames(groups []tlsreport.GroupReport) []string {
	names := []string{}
	for _, group := range groups {
		names = append(names, group.Name)
	}
	return names
}

func schemeNames(schemes []tlsreport.SchemeReport) []string {
	names := []string{}
	for _, scheme := range schemes {
		names = append(names, scheme.Name)
	}
	return names
}

// TestTLS12SchemeCurveComesFromKey checks that a TLS 1.2 server with a
// P-384 key that signs with "ecdsa_secp256r1_sha256" is not reported as
// using P-256: in TLS 1.2 that scheme means only "ECDSA with SHA-256".
func TestTLS12SchemeCurveComesFromKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	port := startTestServer(t, &tls.Config{
		Certificates: []tls.Certificate{makeCertificate(t, key, "p384.test")},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	s := &Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}
	report := s.Scan()

	found := false
	for _, scheme := range report.SignatureSchemes.TLS12 {
		if scheme.ID != "0x0403" {
			continue
		}
		found = true
		if scheme.Name != "ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-384 key)" {
			t.Errorf("name = %q", scheme.Name)
		}
		if got := strings.Join(scheme.Primitives, ", "); got != "ECDSA, P-384, SHA-256" {
			t.Errorf("primitives = %s, want ECDSA, P-384, SHA-256", got)
		}
	}
	if !found {
		t.Fatalf("0x0403 not found in %v", schemeNames(report.SignatureSchemes.TLS12))
	}
}

// TestConnectRetriesWhenBusy checks that a STARTTLS server saying "busy"
// is retried rather than treated as a failure.
func TestConnectRetriesWhenBusy(t *testing.T) {
	port := startTestServer(t, testServerConfig(t))

	calls := 0
	s := &Scanner{
		Address: "127.0.0.1:" + port,
		Timeout: 2 * time.Second,
		Prepare: func(conn net.Conn) (net.Conn, error) {
			calls++
			if calls == 1 {
				return nil, starttls.ErrServerBusy // busy the first time only
			}
			return conn, nil
		},
	}

	conn, err := s.connect()
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	conn.Close()
	if calls != 2 {
		t.Errorf("Prepare called %d times, want 2", calls)
	}
}

// TestScanStopsWhenBlocked checks that once a server says it has blocked
// us (MySQL/MariaDB error 1129), the scan makes no more connections, which
// would only add to the server's count of failures, and says the results
// are incomplete.
func TestScanStopsWhenBlocked(t *testing.T) {
	port := startTestServer(t, testServerConfig(t))

	calls := 0
	s := &Scanner{
		Address: "127.0.0.1:" + port,
		Timeout: 2 * time.Second,
		Prepare: func(conn net.Conn) (net.Conn, error) {
			calls++
			return nil, fmt.Errorf("mysql STARTTLS: %w", starttls.ErrHostBlocked)
		},
	}
	report := s.Scan()

	if calls != 1 {
		t.Errorf("Prepare called %d times, want 1", calls)
	}
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "SCAN STOPPED EARLY") {
		t.Errorf("problems = %q, want just the scan-stopped message", report.Problems)
	}
}

// TestECDSAOnlyServer scans a server with only an ECDSA P-256 certificate.
//
// It checks two things:
//
//   - All its TLS 1.2 curves are found. (Testing one curve at a time used
//     to miss x25519 on OpenSSL servers with ECDSA certificates: in TLS 1.2
//     the client's curve list also says which certificate curves it can
//     check, so offering only x25519 made OpenSSL think we could not check
//     its P-256 certificate. Go's server does not apply that rule, so this
//     test cannot catch that mistake; it was checked against OpenSSL.)
//   - The scan stays well under 100 connections. MySQL and MariaDB block a
//     client after max_connect_errors (100 by default) failed connections.
func TestECDSAOnlyServer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	port := startTestServer(t, &tls.Config{
		Certificates: []tls.Certificate{makeCertificate(t, key, "ecdsa.test")},
		MinVersion:   tls.VersionTLS12,
	})

	connections := 0
	s := &Scanner{
		Address: "127.0.0.1:" + port,
		Host:    "127.0.0.1",
		Timeout: 2 * time.Second,
		Prepare: func(conn net.Conn) (net.Conn, error) { connections++; return conn, nil }, // runs on every connection
	}
	report := s.Scan()

	checkNames(t, "TLS 1.2 curves", groupNames(report.KeyExchange.LegacyECDHECurves),
		[]string{"x25519", "secp256r1 (P-256)", "secp384r1 (P-384)"},
		[]string{"x448"})
	checkNames(t, "TLS 1.3 signature schemes", schemeNames(report.SignatureSchemes.TLS13),
		[]string{"ecdsa_secp256r1_sha256"},
		[]string{"rsa_pss_rsae_sha256", "ecdsa_secp384r1_sha384"})

	t.Logf("the scan made %d connections", connections)
	if connections > 60 {
		t.Errorf("the scan made %d connections; keep it well under 100 (see docs/PROTOCOLS.md, MySQL)", connections)
	}
}

// TestCurvesOfServerThatNeedsItsCertificateCurve: OpenSSL and others refuse a
// client whose curve list leaves out the curve of their own ECDSA
// certificate (it could not check the certificate). The curve scan removes
// each curve it finds from the next offer, so without care it removes P-256
// and the server then refuses, hiding P-384 and P-521. This server applies
// that rule.
func TestCurvesOfServerThatNeedsItsCertificateCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{makeCertificate(t, key, "ecdsa.test")},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			for _, curve := range hello.SupportedCurves {
				if curve == tls.CurveP256 {
					return nil, nil // use the config above
				}
			}
			return nil, errors.New("the client cannot check this server's certificate curve")
		},
		// Go's order, which the scan sees as the server's choice: x25519,
		// P-256, P-384, P-521.
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	}
	port := startTestServer(t, config)
	s := &Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}
	report := s.Scan()
	checkNames(t, "TLS 1.2 curves", groupNames(report.KeyExchange.LegacyECDHECurves),
		[]string{"x25519", "secp256r1 (P-256)", "secp384r1 (P-384)", "secp521r1 (P-521)"},
		[]string{"x448"})
}

// TestCipherSuitePreferenceIsChecked: a listing of two or more suites says
// whether the server enforces its own order or follows the client's (which
// one depends on the server, so only that an answer is given is checked
// here), and reversedIDs does not change the list it is given.
func TestCipherSuitePreferenceIsChecked(t *testing.T) {
	port := startTestServer(t, testServerConfig(t))
	s := &Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}
	report := s.Scan()
	for _, listing := range report.CipherSuites {
		if len(listing.Suites) >= 2 && listing.Preference != tlsreport.PreferenceServer && listing.Preference != tlsreport.PreferenceClient {
			t.Errorf("%s has %d suites and preference %q", listing.Version, len(listing.Suites), listing.Preference)
		}
		if len(listing.Suites) < 2 && listing.Preference != "" {
			t.Errorf("%s has %d suite(s) and preference %q, want none", listing.Version, len(listing.Suites), listing.Preference)
		}
	}

	ids := []uint16{1, 2, 3}
	if got := reversedIDs(ids); got[0] != 3 || got[2] != 1 || ids[0] != 1 {
		t.Errorf("reversedIDs(%v) = %v, and the original must stay as it was: %v", ids, got, ids)
	}
}
