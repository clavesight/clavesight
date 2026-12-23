package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/quic"
)

// startServer starts a local QUIC server accepting the given groups.
func startServer(t *testing.T, accepted []tls.CurveID) string {
	t.Helper()
	return startServerWith(t, accepted, func(*tls.Config) {})
}

// startServerWith does the same, with the TLS settings changed.
func startServerWith(t *testing.T, accepted []tls.CurveID, change func(*tls.Config)) string {
	t.Helper()
	config := serverConfig(t)
	config.CurvePreferences = accepted
	change(config)
	endpoint, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{TLSConfig: config})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeNow(endpoint) })
	return endpoint.LocalAddr().String()
}

// closeNow closes a server without waiting for its connections to wind down.
func closeNow(endpoint *quic.Endpoint) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = endpoint.Close(ctx)
}

// serverConfig is the settings of an HTTP/3 server with a certificate of its
// own.
func serverConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
}

func TestScanFindsGroups(t *testing.T) {
	address := startServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384})
	scanner := &Scanner{Address: address, Host: "localhost", Timeout: 2 * time.Second}
	report := scanner.Scan()
	if strings.Join(scanner.Applications, " ") != "h3" {
		t.Errorf("applications = %q", scanner.Applications)
	}

	names := []string{}
	for _, group := range report.KeyExchange.TLS13Groups {
		names = append(names, group.Name)
	}
	if got := strings.Join(names, ", "); got != "X25519MLKEM768, secp384r1 (P-384)" {
		t.Errorf("groups = %q", got)
	}
	if len(report.Certificates) != 1 || len(report.CipherSuites[0].Suites) != 1 || len(report.Problems) != 0 {
		t.Errorf("certificates %d, suites %+v, problems %v", len(report.Certificates), report.CipherSuites, report.Problems)
	}
}

func TestScanNoServer(t *testing.T) {
	report := (&Scanner{Address: "127.0.0.1:1", Host: "localhost", Timeout: 200 * time.Millisecond}).Scan()
	if report.ProtocolVersions[0].Supported || len(report.Problems) != 1 {
		t.Errorf("report = %+v", report)
	}
}
