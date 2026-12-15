package tlsscan

import (
	"crypto/tls"
	"errors"
	"slices"
	"testing"
	"time"
)

// A server that refuses clients naming no application protocol is still
// scanned, and the report says what was needed.
func TestScanServerRequiringALPN(t *testing.T) {
	config := testServerConfig(t)
	config.NextProtos = []string{"ntske/1"}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) == 0 {
			return nil, errors.New("no ALPN")
		}
		return nil, nil
	}
	address := startTestServer(t, config)

	report := (&Scanner{Address: "127.0.0.1:" + address, Host: "localhost", Timeout: 2 * time.Second}).Scan()
	if !slices.Contains(report.Notes, alpnNote) || len(report.KeyExchange.TLS13Groups) == 0 || len(report.Certificates) == 0 {
		t.Errorf("notes %v, groups %v, problems %v", report.Notes, report.KeyExchange.TLS13Groups, report.Problems)
	}
}
