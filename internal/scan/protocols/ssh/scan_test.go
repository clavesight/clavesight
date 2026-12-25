package ssh

// These tests start a small SSH server on this computer, using the
// golang.org/x/crypto/ssh library, and scan it. The server has three host
// keys (Ed25519, ECDSA P-256 and RSA), so we can check all are found.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/data/report/sshreport"
)

// startTestServer starts an SSH server on a free local port and returns its
// address. The server stops when the test ends.
func startTestServer(t *testing.T) string {
	t.Helper()
	_, ed25519Key, _ := ed25519.GenerateKey(rand.Reader)
	ecdsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	signers := []ssh.Signer{}
	for _, key := range []crypto.Signer{ed25519Key, ecdsaKey, rsaKey} {
		signer, err := ssh.NewSignerFromSigner(key)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, signer)
	}
	return startServerWith(t, signers...)
}

// startServerWith is the same with host keys, or certificates, of the test's own.
func startServerWith(t *testing.T, signers ...ssh.Signer) string {
	t.Helper()

	config := &ssh.ServerConfig{NoClientAuth: true}
	for _, signer := range signers {
		config.AddHostKey(signer)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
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
				// Run the handshake, then hang up.
				_, _, _, _ = ssh.NewServerConn(conn, config)
				conn.Close()
			}()
		}
	}()

	return listener.Addr().String()
}

// A server shows a post-quantum key, and a certificate for that key signed by another:
// both are listed, with the one fingerprint that OpenSSH shows for them.
func TestPostQuantumHostKeys(t *testing.T) {
	composite, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	pure, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	signer := func(key any) ssh.Signer {
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	host, authority := signer(composite), signer(pure)
	certificate := &ssh.Certificate{Key: host.PublicKey(), KeyId: "web", CertType: ssh.HostCert, ValidPrincipals: []string{"web.example"}, ValidBefore: ssh.CertTimeInfinity}
	if err := certificate.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	certified, err := ssh.NewCertSigner(certificate, host)
	if err != nil {
		t.Fatal(err)
	}
	report := (&Scanner{Address: startServerWith(t, host, certified), Timeout: 2 * time.Second}).Scan()
	if len(report.Problems) != 0 || len(report.HostKeys) != 2 {
		t.Fatalf("problems %v, keys %+v", report.Problems, report.HostKeys)
	}
	for _, key := range report.HostKeys {
		if key.Algorithm != "ML-DSA-44+Ed25519" || key.SHA256Fingerprint != ssh.FingerprintSHA256(host.PublicKey()) {
			t.Errorf("%+v", key)
		}
		if c := key.Certificate; (c != nil) != (key.KeyType == "ssh-mldsa44-ed25519-cert") || c != nil && (c.SigningKeyAlgorithm != "ML-DSA-65" || c.SigningKeySHA256 != ssh.FingerprintSHA256(authority.PublicKey())) {
			t.Errorf("%s: certificate %+v", key.KeyType, c)
		}
	}
}

// Go's own key types, which are ML-DSA alone.
func TestPureMLDSAHostKey(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	report := (&Scanner{Address: startServerWith(t, signer), Timeout: 2 * time.Second}).Scan()
	if len(report.Problems) != 0 || len(report.HostKeys) != 1 || report.HostKeys[0].Algorithm != "ML-DSA-87" || report.HostKeys[0].KeyType != "ssh-mldsa-87" {
		t.Errorf("problems %v, keys %+v", report.Problems, report.HostKeys)
	}
}

func TestScanFindsCapabilities(t *testing.T) {
	address := startTestServer(t)

	s := &Scanner{Address: address, Timeout: 2 * time.Second}
	report := s.Scan()

	if len(report.Problems) != 0 {
		t.Errorf("unexpected problems: %v", report.Problems)
	}
	if report.ServerBanner == "" {
		t.Error("server banner missing")
	}

	// Key exchange: the library offers post-quantum and classic methods.
	kexNames := map[string]string{}
	for _, kex := range report.KeyExchange {
		kexNames[kex.Name] = kex.Type
	}
	if kexNames["mlkem768x25519-sha256"] != sshreport.TypeHybridPQ {
		t.Errorf("mlkem768x25519-sha256 missing or wrongly typed: %v", kexNames)
	}
	if kexNames["curve25519-sha256"] != sshreport.TypeEllipticCurve {
		t.Errorf("curve25519-sha256 missing or wrongly typed: %v", kexNames)
	}

	// Host keys: three distinct keys, with RSA serving several algorithms.
	keys := map[string]sshreport.HostKeyReport{}
	for _, key := range report.HostKeys {
		keys[key.Algorithm] = key
	}
	if len(report.HostKeys) != 3 {
		t.Errorf("got %d host keys, want 3: %+v", len(report.HostKeys), report.HostKeys)
	}
	if keys["RSA"].Bits != 2048 || len(keys["RSA"].UsedFor) < 2 {
		t.Errorf("RSA host key = %+v, want 2048 bits serving several algorithms", keys["RSA"])
	}
	if keys["ECDSA"].Curve != "P-256" {
		t.Errorf("ECDSA host key = %+v, want curve P-256", keys["ECDSA"])
	}
	if _, found := keys["Ed25519"]; !found {
		t.Error("Ed25519 host key missing")
	}

	// The ciphers, MACs and compression the library offers, with their
	// building blocks, and none marked as one direction only.
	ciphers := map[string]sshreport.AlgorithmReport{}
	for _, a := range report.Encryption {
		ciphers[a.Name] = a
		if a.Direction != "" {
			t.Errorf("%s marked %q", a.Name, a.Direction)
		}
	}
	if got := strings.Join(ciphers["aes128-gcm@openssh.com"].Primitives, ","); got != "AES-128,GCM" {
		t.Errorf("aes128-gcm@openssh.com primitives = %q (ciphers %v)", got, report.Encryption)
	}
	macs := map[string]sshreport.AlgorithmReport{}
	for _, a := range report.MAC {
		macs[a.Name] = a
	}
	if macs["hmac-sha2-256-etm@openssh.com"].Description != "HMAC-SHA-256, encrypt-then-MAC" {
		t.Errorf("MACs = %+v", report.MAC)
	}
	if len(report.Compression) != 1 || report.Compression[0].Name != "none" {
		t.Errorf("compression = %+v", report.Compression)
	}
}

// TestMergeDirections: one list from the two directions of a KEXINIT
// list, with a name offered one way only marked.
func TestMergeDirections(t *testing.T) {
	got := mergeDirections([]string{"aes256-ctr", "aes128-ctr"}, []string{"aes128-ctr", "3des-cbc"})
	want := []directedName{
		{"aes256-ctr", directionClientToServer},
		{"aes128-ctr", ""},
		{"3des-cbc", directionServerToClient},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseKexInitRejectsShortMessage(t *testing.T) {
	if _, err := parseKexInit([]byte{messageKexInit, 1, 2}); err == nil {
		t.Error("expected an error for a truncated KEXINIT")
	}
}

// startPenalisingServer passes the first connections on to a test server
// and refuses the rest as OpenSSH 9.8 and later does.
func startPenalisingServer(t *testing.T, allowed int) string {
	t.Helper()
	server := startTestServer(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for count := 1; ; count++ {
			conn, err := listener.Accept()
			if err != nil {
				return // the listener was closed
			}
			if count > allowed {
				conn.Write([]byte(sshreport.RefusalGreeting + "\r\n"))
				conn.Close()
				continue
			}
			go func() {
				defer conn.Close()
				onward, err := net.Dial("tcp", server)
				if err != nil {
					return
				}
				defer onward.Close()
				go io.Copy(onward, conn)
				io.Copy(conn, onward)
			}()
		}
	}()
	return listener.Addr().String()
}

// A server that starts refusing part-way, or from the start, must be said
// to be doing so, not leave a report quietly short.
func TestPenalisedScan(t *testing.T) {
	for _, allowed := range []int{0, 2} {
		s := &Scanner{Address: startPenalisingServer(t, allowed), Timeout: 2 * time.Second}
		report := s.Scan()
		if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], sshreport.RefusalAdvice) {
			t.Errorf("%d connections allowed: problems = %q", allowed, report.Problems)
		}
		if allowed > 0 && (len(report.KeyExchange) == 0 || len(report.HostKeys) == 0) {
			t.Errorf("%d connections allowed: lost what the first ones found", allowed)
		}
	}
}
