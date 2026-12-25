package starttls

// These tests check the server side (Accept, for listening mode). The
// main test pairs it with the client side (Negotiate) for every protocol:
// the client side has been tested against real servers, so if the two
// agree and a real TLS ClientHello comes through, Accept plays the server
// correctly. The other tests cover clients that do not ask for TLS.

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// loopbackPair returns the two ends of a local TCP connection. (net.Pipe
// would not do: it has no buffer, and both sides sometimes write at once.)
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
	_ = clientSide.SetDeadline(time.Now().Add(5 * time.Second))
	_ = serverSide.SetDeadline(time.Now().Add(5 * time.Second))
	return clientSide, serverSide
}

// readClientHelloStart reads the first 6 bytes of what should be a TLS
// ClientHello and checks them: record type 22 (handshake), and handshake
// type 1 (ClientHello).
func readClientHelloStart(reader io.Reader) bool {
	start := make([]byte, 6)
	if _, err := io.ReadFull(reader, start); err != nil {
		return false
	}
	return start[0] == 22 && start[5] == 1
}

func TestAcceptWithOurOwnClient(t *testing.T) {
	for _, p := range Protocols() {
		protocol := p.Name
		clientSide, serverSide := loopbackPair(t)

		// The client side: Negotiate, then start a TLS handshake.
		clientResult := make(chan error, 1)
		go func() {
			ready, err := Negotiate(clientSide, protocol, "chat.test")
			if err != nil {
				clientResult <- err
				return
			}
			_ = tls.Client(ready, &tls.Config{InsecureSkipVerify: true}).Handshake()
			clientResult <- nil
		}()

		accepted, err := Accept(serverSide, bufio.NewReader(serverSide), protocol)
		if err != nil {
			t.Errorf("%s: Accept failed: %v (transcript %v)", protocol, err, accepted.Transcript)
			continue
		}
		if !readClientHelloStart(accepted.Reader) {
			t.Errorf("%s: no ClientHello after Accept (transcript %v)", protocol, accepted.Transcript)
		}
		if accepted.Protocol != protocol {
			t.Errorf("%s: taken for %q", protocol, accepted.Protocol)
		}
		if len(accepted.Transcript) < 2 || accepted.DirectTLS {
			t.Errorf("%s: transcript %v, direct TLS %v", protocol, accepted.Transcript, accepted.DirectTLS)
		}
		serverSide.Close()
		if err := <-clientResult; err != nil {
			t.Errorf("%s: the client side failed: %v", protocol, err)
		}
	}
}

func TestAcceptSMTPTranscript(t *testing.T) {
	clientSide, serverSide := loopbackPair(t)
	go func() {
		reader := bufio.NewReader(clientSide)
		readText(reader) // greeting
		io.WriteString(clientSide, "EHLO laptop.test\r\n")
		for !strings.HasPrefix(readText(reader), "250 ") {
		}
		io.WriteString(clientSide, "AUTH PLAIN c2VjcmV0\r\n") // a login attempt: refused, and hidden
		readText(reader)
		io.WriteString(clientSide, "STARTTLS\r\n")
	}()
	accepted, err := Accept(serverSide, bufio.NewReader(serverSide), SMTP)
	if err != nil {
		t.Fatal(err)
	}
	transcript := strings.Join(accepted.Transcript, "\n")
	for _, want := range []string{"client: EHLO laptop.test", "server: 250 STARTTLS", "client: AUTH (hidden)", "server: 530", "server: 220 Ready to start TLS"} {
		if !strings.Contains(transcript, want) {
			t.Errorf("transcript lacks %q:\n%s", want, transcript)
		}
	}
	if strings.Contains(transcript, "c2VjcmV0") {
		t.Error("the login was recorded")
	}
}

func TestAcceptClientsThatDoNotAskForTLS(t *testing.T) {
	tests := []struct {
		protocol  string
		client    func(conn net.Conn)
		wantError string
	}{
		{SMTP, func(conn net.Conn) {
			readText(bufio.NewReader(conn))
			io.WriteString(conn, "QUIT\r\n")
		}, "without asking for TLS"},
		{Postgres, func(conn net.Conn) {
			startup := binary.BigEndian.AppendUint32([]byte{0, 0, 0, 8}, postgresProtocol3)
			conn.Write(startup)
		}, "sslmode=disable"},
		{RDP, func(conn net.Conn) {
			request := append([]byte{}, rdpConnectionRequest...)
			request[15] = 0 // offer standard RDP security only
			conn.Write(request)
		}, "standard RDP security"},
		{LDAP, func(conn net.Conn) {
			// A simple bind: message 1, bind request for "cn=x".
			conn.Write([]byte{0x30, 0x0e, 0x02, 0x01, 0x01, 0x60, 0x09, 0x02, 0x01, 0x03, 0x04, 0x04, 'c', 'n', '=', 'x', 0x80, 0x00})
		}, "bind (login) request instead of StartTLS"},
		{MySQL, func(conn net.Conn) {
			readMySQLPacket(bufio.NewReader(conn))
			conn.Write(mysqlPacket(1, append([]byte{0x00, 0x82, 0x00, 0x00}, make([]byte, 60)...))) // no CLIENT_SSL
		}, "ssl-mode=DISABLED"},
		{MSSQL, func(conn net.Conn) {
			request := append([]byte{}, tdsPreLoginRequest...)
			request[8+26+6] = tdsEncryptNotSupported
			conn.Write(request)
		}, "does not support encryption"},
	}
	for _, test := range tests {
		clientSide, serverSide := loopbackPair(t)
		go test.client(clientSide)
		_, err := Accept(serverSide, bufio.NewReader(serverSide), test.protocol)
		if err == nil || !strings.Contains(err.Error(), test.wantError) {
			t.Errorf("%s: got error %v, want one containing %q", test.protocol, err, test.wantError)
		}
	}
}

func TestAcceptDirectTLS(t *testing.T) {
	// A SQL Server client in strict mode (TDS 8.0), or a PostgreSQL 17
	// client with direct TLS, starts with a ClientHello straight away.
	for _, protocol := range []string{MSSQL, Postgres, XMPPServer, IRC} {
		clientSide, serverSide := loopbackPair(t)
		go func() { _ = tls.Client(clientSide, &tls.Config{InsecureSkipVerify: true}).Handshake() }()
		accepted, err := Accept(serverSide, bufio.NewReader(serverSide), protocol)
		if err != nil || !accepted.DirectTLS {
			t.Errorf("%s: err %v, direct TLS %v", protocol, err, accepted.DirectTLS)
			continue
		}
		if !readClientHelloStart(accepted.Reader) {
			t.Errorf("%s: no ClientHello", protocol)
		}
	}
}

func TestHidePassword(t *testing.T) {
	tests := map[string]string{
		"PASS secret":            "PASS (hidden)",
		"a1 LOGIN user secret":   "a1 LOGIN (hidden)",
		"AUTH PLAIN AGZvbwBiYXI": "AUTH (hidden)",
		"AUTH TLS":               "AUTH TLS",
		"EHLO laptop":            "EHLO laptop",
	}
	for line, want := range tests {
		if got := hidePassword(line); got != want {
			t.Errorf("hidePassword(%q) = %q, want %q", line, got, want)
		}
	}
}
