package tlsscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestOwnTLS13ReadsCertificate starts a normal Go TLS 1.3 server and checks
// that our own small client reads the same certificate the server sends.
// (The real reason for the client is servers that Go's own client cannot
// talk to, such as ML-DSA ones; those are tried by hand, see the test notes.)
func TestOwnTLS13ReadsCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "own-tls13.test"},
		DNSNames:     []string{"own-tls13.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				c.(*tls.Conn).Handshake() // fails when the client stops early; that is expected
			}()
		}
	}()

	// Try each cipher suite on its own, so every code path is used.
	for _, suite := range []uint16{suiteAES128GCM, suiteAES256GCM, suiteChaCha} {
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		chain, err := readCertificatesTLS13(conn, "own-tls13.test", nil, []uint16{groupX25519MLKEM768, tlsreport.GroupX25519}, []uint16{suite})
		conn.Close()
		if err != nil {
			t.Fatalf("suite %#x: %v", suite, err)
		}
		if len(chain) != 1 || chain[0].Subject.CommonName != "own-tls13.test" {
			t.Fatalf("suite %#x: wrong certificates: %v", suite, chain)
		}
	}
}
