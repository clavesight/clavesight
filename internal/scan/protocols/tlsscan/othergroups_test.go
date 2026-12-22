package tlsscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestPostQuantumOnlyServer: a server that accepts no classical group is
// scanned as fully as any other.
func TestPostQuantumOnlyServer(t *testing.T) {
	for name, group := range map[string]tls.CurveID{
		"X25519MLKEM768":     tls.X25519MLKEM768,
		"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
		"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			port := startTestServer(t, &tls.Config{
				Certificates:     []tls.Certificate{makeCertificate(t, key, "pq.example")},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{group},
			})
			report := (&Scanner{Address: "127.0.0.1:" + port, Host: "127.0.0.1", Timeout: 2 * time.Second}).Scan()
			checkNames(t, "groups", groupNames(report.KeyExchange.TLS13Groups), []string{name}, []string{"x25519"})
			// These two need a key the server can use, not only its name.
			if len(report.SignatureSchemes.TLS13) == 0 {
				t.Error("no signature schemes found")
			}
			if len(report.CipherSuites) != 1 || len(report.CipherSuites[0].Suites) < 2 {
				t.Errorf("cipher suites: %+v", report.CipherSuites)
			}
			for _, problem := range report.Problems {
				t.Errorf("problem: %s", problem)
			}
		})
	}
}

// Every key must be the size its group needs, or a server refuses it.
func TestPostQuantumKeyShareSizes(t *testing.T) {
	for group, size := range map[uint16]int{0x11EC: 1184 + 32, 0x11EB: 65 + 1184, 0x11ED: 97 + 1568, 0x0201: 1184, 0x0202: 1568} {
		if shares := postQuantumKeyShare(group); len(shares) != 1 || len(shares[0].PublicKey) != size {
			t.Errorf("%s: %d shares", tlsreport.HexID(group), len(shares))
		}
	}
	if len(postQuantumKeyShare(0x0200)) != 0 {
		t.Error("ML-KEM-512 has no key")
	}
}
