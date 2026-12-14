package sshscan

// These tests check the client side (listening mode): reading an SSH
// client's banner and KEXINIT. The client is the golang.org/x/crypto/ssh
// library's.

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// loopbackPair returns the two ends of a real local TCP connection. (A
// net.Pipe would not do: it has no buffer, so both sides sending their
// banners at once would wait for each other for ever.)
func loopbackPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientSide, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverSide, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clientSide.Close(); serverSide.Close() })
	_ = serverSide.SetDeadline(time.Now().Add(5 * time.Second))
	return clientSide, serverSide
}

func TestScanClientWithGoClient(t *testing.T) {
	clientSide, serverSide := loopbackPair(t)

	go func() {
		config := &ssh.ClientConfig{
			User:            "test",
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Config: ssh.Config{
				KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group14-sha256"},
				Ciphers:      []string{"aes256-gcm@openssh.com", "aes128-ctr"},
				MACs:         []string{"hmac-sha2-512-etm@openssh.com", "hmac-sha1"},
			},
			HostKeyAlgorithms: []string{
				ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256,
			},
		}
		_, _, _, _ = ssh.NewClientConn(clientSide, "client.test:22", config)
	}()

	report := ScanClient(bufio.NewReader(serverSide), serverSide)
	if len(report.Problems) != 0 {
		t.Fatalf("problems: %v", report.Problems)
	}
	if !strings.HasPrefix(report.ClientBanner, "SSH-2.0-Go") {
		t.Errorf("banner = %q", report.ClientBanner)
	}

	names := []string{}
	for _, kex := range report.KeyExchange {
		names = append(names, kex.Name)
		if len(kex.Primitives) == 0 {
			t.Errorf("%s has no primitives", kex.Name)
		}
	}
	// The library adds the older name for X25519 by itself.
	if strings.Join(names, ",") != "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256" {
		t.Errorf("key exchange = %v", names)
	}
	if report.KeyExchange[0].Type != typeHybridPQ {
		t.Errorf("type = %q", report.KeyExchange[0].Type)
	}

	names = []string{}
	for _, algorithm := range report.HostKeyAlgorithms {
		names = append(names, algorithm.Name)
	}
	if strings.Join(names, ",") != "ssh-ed25519,rsa-sha2-256" {
		t.Errorf("host key algorithms = %v", names)
	}

	// The library adds client markers, which are reported separately.
	markers := []string{}
	for _, marker := range report.ExtensionMarkers {
		markers = append(markers, marker.Name)
	}
	if !strings.Contains(strings.Join(markers, ","), "kex-strict-c-v00@openssh.com") {
		t.Errorf("markers = %v", markers)
	}

	// The ciphers and MACs, in the client's order.
	names = []string{}
	for _, a := range report.Encryption {
		names = append(names, a.Name)
	}
	if strings.Join(names, ",") != "aes256-gcm@openssh.com,aes128-ctr" {
		t.Errorf("ciphers = %v", names)
	}
	names = []string{}
	for _, a := range report.MAC {
		names = append(names, a.Name)
	}
	if strings.Join(names, ",") != "hmac-sha2-512-etm@openssh.com,hmac-sha1" {
		t.Errorf("MACs = %v", names)
	}
}

func TestScanClientNotSSH(t *testing.T) {
	clientSide, serverSide := loopbackPair(t)
	go func() {
		// Read our banner, answer with nonsense, and hang up.
		buffer := make([]byte, 100)
		_, _ = clientSide.Read(buffer)
		_, _ = clientSide.Write([]byte("hello\r\n"))
		clientSide.Close()
	}()
	report := ScanClient(bufio.NewReader(serverSide), serverSide)
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "did not receive an SSH banner") {
		t.Errorf("problems = %v", report.Problems)
	}
}

func TestHostKeyBaseName(t *testing.T) {
	tests := map[string]string{
		"ssh-ed25519":                         "ssh-ed25519",
		"ssh-ed25519-cert-v01@openssh.com":    "ssh-ed25519",
		"sk-ssh-ed25519@openssh.com":          "sk-ssh-ed25519@openssh.com",
		"sk-ssh-ed25519-cert-v01@openssh.com": "sk-ssh-ed25519@openssh.com",
	}
	for name, want := range tests {
		if got := hostKeyBaseName(name); got != want {
			t.Errorf("hostKeyBaseName(%q) = %q, want %q", name, got, want)
		}
	}
	if primitives := primitivesForHostKeyAlgorithm("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"); len(primitives) == 0 {
		t.Error("the certificate version of a security key type should have primitives")
	}
}
