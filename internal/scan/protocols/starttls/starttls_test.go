package starttls

// Each test starts a small stand-in server that plays the server's side of
// one protocol's plain-text conversation, then (if it agreed) does a real
// TLS handshake using Go's crypto/tls. The test passes if Negotiate gets
// through the conversation and the TLS handshake then works.

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// serverScript plays the server's side of the plain-text part. It returns
// true if the server agreed to start TLS.
type serverScript func(conn net.Conn, reader *bufio.Reader) bool

// startServer starts a stand-in server running the script on each
// connection, and returns its address.
func startServer(t *testing.T, script serverScript) string {
	t.Helper()
	config := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if script(conn, bufio.NewReader(conn)) {
					_ = tls.Server(conn, config).Handshake()
				}
			}()
		}
	}()
	return listener.Addr().String()
}

// negotiateAndHandshake connects, runs Negotiate, then does a TLS handshake.
func negotiateAndHandshake(address string, protocol string, domain string) error {
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	ready, err := Negotiate(conn, protocol, domain)
	if err != nil {
		return err
	}
	return tls.Client(ready, &tls.Config{InsecureSkipVerify: true}).Handshake()
}

// testCertificate makes a throwaway self-signed certificate.
func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// expectLine reads one line and reports whether it is the expected one.
func expectLine(reader *bufio.Reader, want string) bool {
	line, err := reader.ReadString('\n')
	return err == nil && strings.TrimRight(line, "\r\n") == want
}

// ---------------------------------------------------------------------------
// The protocols, each played correctly
// ---------------------------------------------------------------------------

func TestNegotiateSuccess(t *testing.T) {
	testCertificateForScripts = testCertificate(t) // for scripts that do their own TLS
	scripts := map[string]serverScript{
		SMTP: func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "220-mail.test ESMTP\r\n220 welcome\r\n")
			if !strings.HasPrefix(readText(reader), "EHLO ") {
				return false
			}
			io.WriteString(conn, "250-mail.test\r\n250-SIZE 1000\r\n250 STARTTLS\r\n")
			if !expectLine(reader, "STARTTLS") {
				return false
			}
			io.WriteString(conn, "220 go ahead\r\n")
			return true
		},
		IMAP: func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "* OK IMAP ready\r\n")
			if !expectLine(reader, "a1 STARTTLS") {
				return false
			}
			io.WriteString(conn, "* some extra information\r\na1 OK begin TLS\r\n")
			return true
		},
		POP3: func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "+OK POP3 ready\r\n")
			if !expectLine(reader, "STLS") {
				return false
			}
			io.WriteString(conn, "+OK begin TLS\r\n")
			return true
		},
		FTP: func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "220 FTP ready\r\n")
			if !expectLine(reader, "AUTH TLS") {
				return false
			}
			io.WriteString(conn, "234 AUTH TLS OK\r\n")
			return true
		},
		LDAP: func(conn net.Conn, reader *bufio.Reader) bool {
			request := make([]byte, len(ldapStartTLSRequest))
			if _, err := io.ReadFull(reader, request); err != nil || !bytes.Equal(request, ldapStartTLSRequest) {
				return false
			}
			// Message 1, extended response, result code 0 (success),
			// empty matched name, empty message.
			conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
			return true
		},
		RDP: func(conn net.Conn, reader *bufio.Reader) bool {
			request := make([]byte, len(rdpConnectionRequest))
			if _, err := io.ReadFull(reader, request); err != nil || !bytes.Equal(request, rdpConnectionRequest) {
				return false
			}
			// Connection confirm, negotiation response: TLS (1) picked.
			conn.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
				0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00})
			return true
		},
		Postgres: func(conn net.Conn, reader *bufio.Reader) bool {
			request := make([]byte, 8)
			if _, err := io.ReadFull(reader, request); err != nil || !bytes.Equal(request, postgresSSLRequest) {
				return false
			}
			conn.Write([]byte("S"))
			return true
		},
		MySQL: mysqlServerScript,
		MSSQL: mssqlServerScript,
		XMPP: func(conn net.Conn, reader *bufio.Reader) bool {
			opening, err := readUntil(reader, "version='1.0'>")
			if err != nil || !strings.Contains(opening, "to='chat.test'") {
				return false
			}
			io.WriteString(conn, "<?xml version='1.0'?><stream:stream xmlns='jabber:client' "+
				"xmlns:stream='http://etherx.jabber.org/streams' id='1' from='chat.test' version='1.0'>"+
				"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>")
			if _, err := readUntil(reader, "/>"); err != nil {
				return false
			}
			io.WriteString(conn, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
			return true
		},
		XMPPServer: func(conn net.Conn, reader *bufio.Reader) bool {
			// A server-to-server stream: the namespace and a sender.
			opening, err := readUntil(reader, "version='1.0'>")
			if err != nil || !strings.Contains(opening, "to='chat.test'") ||
				!strings.Contains(opening, "xmlns='jabber:server'") || !strings.Contains(opening, "from='") {
				return false
			}
			io.WriteString(conn, "<?xml version='1.0'?><stream:stream xmlns='jabber:server' "+
				"xmlns:stream='http://etherx.jabber.org/streams' id='1' from='chat.test' version='1.0'>"+
				"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>")
			if _, err := readUntil(reader, "/>"); err != nil {
				return false
			}
			io.WriteString(conn, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
			return true
		},
		NNTP: func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "200 news.test ready (posting ok)\r\n")
			if !expectLine(reader, "STARTTLS") {
				return false
			}
			io.WriteString(conn, "382 Continue with TLS negotiation\r\n")
			return true
		},
		Sieve: func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "\"IMPLEMENTATION\" \"Test Sieve\"\r\n\"SIEVE\" \"fileinto\"\r\n\"STARTTLS\"\r\nOK \"ready.\"\r\n")
			if !expectLine(reader, "STARTTLS") {
				return false
			}
			io.WriteString(conn, "OK \"Begin TLS negotiation now.\"\r\n")
			return true
		},
		IRC: func(conn net.Conn, reader *bufio.Reader) bool {
			// A NOTICE and a PING come first; the PING must be answered
			// (we only check that the STARTTLS arrives, then PONG).
			io.WriteString(conn, ":irc.test NOTICE * :*** Looking up your hostname...\r\nPING :1234\r\n")
			if !expectLine(reader, "STARTTLS") || !expectLine(reader, "PONG :1234") {
				return false
			}
			io.WriteString(conn, ":irc.test 670 * :STARTTLS successful, go ahead with TLS handshake\r\n")
			return true
		},
		LMTP: func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "220 mail.test LMTP ready\r\n")
			if !strings.HasPrefix(readText(reader), "LHLO ") {
				return false
			}
			io.WriteString(conn, "250-mail.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
			if !expectLine(reader, "STARTTLS") {
				return false
			}
			io.WriteString(conn, "220 Begin TLS negotiation now.\r\n")
			return true
		},
	}

	for _, p := range Protocols() {
		protocol := p.Name
		script, found := scripts[protocol]
		if !found {
			t.Errorf("no test for protocol %s", protocol)
			continue
		}
		address := startServer(t, script)
		if err := negotiateAndHandshake(address, protocol, "chat.test"); err != nil {
			t.Errorf("%s: %v", protocol, err)
		}
	}
}

// readText reads one line, without its line ending.
func readText(reader *bufio.Reader) string {
	line, _ := reader.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

// ---------------------------------------------------------------------------
// Servers that say no: each must give a clear error, not hang or succeed
// ---------------------------------------------------------------------------

func TestNegotiateRefused(t *testing.T) {
	tests := []struct {
		protocol  string
		script    serverScript
		wantError string
	}{
		{SMTP, func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "220 mail.test ESMTP\r\n")
			readText(reader)
			io.WriteString(conn, "250-mail.test\r\n250 SIZE 1000\r\n")
			return false
		}, "does not offer STARTTLS"},
		{IMAP, func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "* OK IMAP ready\r\n")
			readText(reader)
			io.WriteString(conn, "a1 BAD unknown command\r\n")
			return false
		}, "refused STARTTLS"},
		{LDAP, func(conn net.Conn, reader *bufio.Reader) bool {
			io.ReadFull(reader, make([]byte, len(ldapStartTLSRequest)))
			// Result code 52: unavailable.
			conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 52, 0x04, 0x00, 0x04, 0x00})
			return false
		}, "result code 52"},
		{RDP, func(conn net.Conn, reader *bufio.Reader) bool {
			io.ReadFull(reader, make([]byte, len(rdpConnectionRequest)))
			// Negotiation failure 2: TLS not allowed.
			conn.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
				0x03, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00})
			return false
		}, "does not allow TLS"},
		{Postgres, func(conn net.Conn, reader *bufio.Reader) bool {
			io.ReadFull(reader, make([]byte, 8))
			conn.Write([]byte("N"))
			return false
		}, "does not support TLS"},
		{NNTP, func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "201 news.test ready\r\n")
			readText(reader)
			io.WriteString(conn, "502 Command unavailable\r\n")
			return false
		}, "refused STARTTLS"},
		{Sieve, func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "\"IMPLEMENTATION\" \"Test Sieve\"\r\nOK \"ready.\"\r\n")
			return false
		}, "does not offer STARTTLS"},
		{Sieve, func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "\"STARTTLS\"\r\nOK \"ready.\"\r\n")
			readText(reader)
			io.WriteString(conn, "NO \"TLS is not available\"\r\n")
			return false
		}, "server answered"},
		{IRC, func(conn net.Conn, reader *bufio.Reader) bool {
			readText(reader)
			io.WriteString(conn, ":irc.test 421 * STARTTLS :Unknown command\r\n")
			return false
		}, "refused STARTTLS"},
		{LMTP, func(conn net.Conn, reader *bufio.Reader) bool {
			io.WriteString(conn, "220 mail.test LMTP ready\r\n")
			readText(reader)
			io.WriteString(conn, "250-mail.test\r\n250 PIPELINING\r\n")
			return false
		}, "does not offer STARTTLS"},
	}

	for _, test := range tests {
		address := startServer(t, test.script)
		err := negotiateAndHandshake(address, test.protocol, "chat.test")
		if err == nil || !strings.Contains(err.Error(), test.wantError) {
			t.Errorf("%s: got error %v, want one containing %q", test.protocol, err, test.wantError)
		}
	}
}

func TestXMPPNeedsDomain(t *testing.T) {
	address := startServer(t, func(conn net.Conn, reader *bufio.Reader) bool { return false })
	for _, protocol := range []string{XMPP, XMPPServer} {
		err := negotiateAndHandshake(address, protocol, "")
		if err == nil || !strings.Contains(err.Error(), "needs a domain") {
			t.Errorf("%s: got error %v, want one about the missing domain", protocol, err)
		}
	}
}
