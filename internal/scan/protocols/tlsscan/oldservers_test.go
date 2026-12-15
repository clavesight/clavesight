package tlsscan

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A server like an old printer: RSA key exchange only.
func TestScanRSAKeyExchangeOnlyServer(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	server.StartTLS()
	defer server.Close()

	scanner := &Scanner{Address: server.Listener.Addr().String(), Host: "127.0.0.1", Timeout: 5 * time.Second}
	state, err := scanner.fetchCertificatesWithStandardTLS()
	chain := state.PeerCertificates
	if err != nil || len(chain) == 0 {
		t.Fatalf("no certificate from an RSA-only server: %v", err)
	}
}

func TestScanPlainHTTPPort(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()

	scanner := &Scanner{Address: server.Listener.Addr().String(), Host: "127.0.0.1", Timeout: 5 * time.Second}
	report := scanner.Scan()
	if !strings.Contains(strings.Join(report.Problems, "\n"), "plain HTTP") {
		t.Errorf("problems do not mention plain HTTP: %q", report.Problems)
	}
}
