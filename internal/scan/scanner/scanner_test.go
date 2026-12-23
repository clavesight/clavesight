package scanner

// These tests check that the protocol is detected correctly, using simple
// stand-in servers that only do what detection looks at.

import (
	"bufio"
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

	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
)

// startListener starts a server on a free local port. Each connection is
// sent "greeting" (if any), then held open briefly and closed.
func startListener(t *testing.T, greeting string) string {
	t.Helper()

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
				if greeting != "" {
					_, _ = conn.Write([]byte(greeting))
				}
				time.Sleep(time.Second)
				conn.Close()
			}()
		}
	}()
	return listener.Addr().String()
}

// mariaDBGreeting is the start of a real MariaDB 11.4 greeting.
const mariaDBGreeting = "[\x00\x00\x00\n11.4.14-MariaDB-ubu2404\x00\x05\x00\x00\x00^76LXW.z\x00\xfe\xff-\x02\x00\xff\x81\x15" +
	"\x00\x00\x00\x00\x00\x00\x1d\x00\x00\x00Aq9eq)s.&t:b\x00mysql_native_password\x00"

func TestDetectProtocol(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		greeting     string
		port         string // the port number detection is told about
		wantProtocol string
		wantStartTLS string
		wantError    bool
	}{
		{"SSH banner", "SSH-2.0-TestServer\r\n", "22", "ssh", "", false},
		{"silent server", "", "443", ProtocolTLS, "", false},
		{"silent server on LDAP port", "", "389", ProtocolTLS, starttls.LDAP, false},
		{"silent server on RDP port", "", "3389", ProtocolTLS, starttls.RDP, false},
		{"silent server on SQL Server port", "", "1433", ProtocolTLS, starttls.MSSQL, false},
		{"silent server on Oracle Net port", "", "1521", "oracle", "", false},
		{"silent server on PPTP port", "", "1723", "pptp", "", false},
		{"SMTP greeting", "220 mail.example.com ESMTP Postfix\r\n", "25", ProtocolTLS, starttls.SMTP, false},
		{"Exchange SMTP greeting", "220 EX01.corp.example Microsoft ESMTP MAIL Service ready\r\n", "25", ProtocolTLS, starttls.SMTP, false},
		{"FTP greeting", "220 Microsoft FTP Service\r\n", "21", ProtocolTLS, starttls.FTP, false},
		{"IMAP greeting", "* OK IMAP4rev1 ready\r\n", "143", ProtocolTLS, starttls.IMAP, false},
		{"POP3 greeting", "+OK POP3 ready\r\n", "110", ProtocolTLS, starttls.POP3, false},
		{"MariaDB greeting", mariaDBGreeting, "3306", ProtocolTLS, starttls.MySQL, false},
		{"MariaDB greeting on another port", mariaDBGreeting, "13306", ProtocolTLS, starttls.MySQL, false},
		{"MySQL error instead of a greeting", "\x0a\x00\x00\x00\xff\x69\x04blocked", "3306", ProtocolTLS, starttls.MySQL, false},
		{"NNTP greeting", "200 news.example.com InterNetNews NNRP server INN 2.7.0 ready (posting ok)\r\n", "119", ProtocolTLS, starttls.NNTP, false},
		{"NNTP greeting, no posting", "201 news.example.com ready (no posting)\r\n", "119", ProtocolTLS, starttls.NNTP, false},
		{"ManageSieve greeting", "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"SIEVE\" \"fileinto\"\r\n\"STARTTLS\"\r\nOK \"ready\"\r\n", "4190", ProtocolTLS, starttls.Sieve, false},
		{"IRC greeting", ":irc.example.com NOTICE * :*** Looking up your hostname...\r\n", "6667", ProtocolTLS, starttls.IRC, false},
		{"IRC greeting without a server name", "NOTICE AUTH :*** Looking up your hostname...\r\n", "6667", ProtocolTLS, starttls.IRC, false},
		{"silent server on IRC port", "", "6667", ProtocolTLS, starttls.IRC, false},
		{"silent server on XMPP server port", "", "5269", ProtocolTLS, starttls.XMPPServer, false},
		{"LMTP greeting", "220 mail.example.com LMTP server ready\r\n", "24", ProtocolTLS, starttls.LMTP, false},
		{"Dovecot LMTP greeting, found by its port", "220 mail.example.com Dovecot ready.\r\n", "24", ProtocolTLS, starttls.LMTP, false},
		{"ambiguous 220 greeting", "220 welcome\r\n", "2121", "", "", true},
		{"unknown greeting", "HELLO THERE\r\n", "9999", "", "", true},
	}

	for _, test := range tests {
		address := startListener(t, test.greeting)
		protocol, startTLS, _, err := detectProtocol(nil, address, test.port, 500*time.Millisecond)
		if test.wantError {
			if err == nil {
				t.Errorf("%s: expected an error, got %q/%q", test.name, protocol, startTLS)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if protocol != test.wantProtocol || startTLS != test.wantStartTLS {
			t.Errorf("%s: detected %q/%q, want %q/%q", test.name, protocol, startTLS, test.wantProtocol, test.wantStartTLS)
		}
	}
}

func TestScanClosedPort(t *testing.T) {
	// Find a free port, then close it, so nothing is listening there.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	listener.Close()

	if _, err := Scan(Options{Host: "127.0.0.1", Port: port, Timeout: time.Second}); err == nil {
		t.Error("expected an error scanning a closed port")
	}
}

func TestScanUnknownProtocol(t *testing.T) {
	address := startListener(t, "")
	host, port, _ := net.SplitHostPort(address)
	if _, err := Scan(Options{Host: host, Port: port, Protocol: "gopher", Timeout: time.Second}); err == nil {
		t.Error("expected an error for an unknown protocol")
	}
}

// TestScanThroughSTARTTLS runs a complete scan of a stand-in SMTP server
// that switches to real TLS (Go's crypto/tls) after STARTTLS. It checks
// that the protocol is detected from the greeting and that every probe,
// including the certificate fetch, goes through the STARTTLS conversation.
// testTLSConfig makes a TLS server configuration with a fresh self-signed
// ECDSA certificate for the given name.
func testTLSConfig(t *testing.T, name string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestScanThroughSTARTTLS(t *testing.T) {
	config := testTLSConfig(t, "mail.test")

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
				reader := bufio.NewReader(conn)
				io.WriteString(conn, "220 mail.test ESMTP\r\n")
				if _, err := reader.ReadString('\n'); err != nil { // EHLO
					return
				}
				io.WriteString(conn, "250-mail.test\r\n250 STARTTLS\r\n")
				if _, err := reader.ReadString('\n'); err != nil { // STARTTLS
					return
				}
				io.WriteString(conn, "220 go ahead\r\n")
				_ = tls.Server(conn, config).Handshake()
			}()
		}
	}()

	host, port, _ := net.SplitHostPort(listener.Addr().String())
	report, err := Scan(Options{Host: host, Port: port, ServerName: "mail.example", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if report.Protocol != ProtocolTLS || report.StartTLS != starttls.SMTP {
		t.Fatalf("protocol = %q/%q, want tls/smtp", report.Protocol, report.StartTLS)
	}
	if len(report.TLS.Problems) != 0 {
		t.Errorf("unexpected problems: %v", report.TLS.Problems)
	}
	if report.Target.Name != "mail.example" {
		t.Errorf("the name asked for: %q", report.Target.Name)
	}
	supported := map[string]bool{}
	for _, version := range report.TLS.ProtocolVersions {
		supported[version.Version] = version.Supported
	}
	if !supported["TLS 1.2"] || !supported["TLS 1.3"] {
		t.Errorf("versions = %v, want TLS 1.2 and 1.3 supported", supported)
	}
	if len(report.TLS.KeyExchange.TLS13Groups) == 0 || len(report.TLS.SignatureSchemes.TLS13) == 0 {
		t.Error("TLS 1.3 groups or signature schemes missing")
	}
	if len(report.TLS.Certificates) != 1 {
		t.Errorf("got %d certificates, want 1", len(report.TLS.Certificates))
	}
}

// TestScanSQLServerStrictOnly scans a stand-in for a SQL Server set to
// "force strict encryption": a plain TLS server, which does not understand
// the TDS 7.x PRELOGIN message. Both ways should be tried, and only the
// strict (TDS 8.0) report kept.
func TestScanSQLServerStrictOnly(t *testing.T) {
	config := testTLSConfig(t, "sql.test")
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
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
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()

	host, port, _ := net.SplitHostPort(listener.Addr().String())
	report, err := Scan(Options{Host: host, Port: port, Protocol: starttls.MSSQL, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if report.TLS != nil {
		t.Errorf("TDS 7.x report should be left out, got one with problems %v", report.TLS.Problems)
	}
	if report.MSSQLStrict == nil {
		t.Fatal("strict (TDS 8.0) report is missing")
	}
	if report.Service != "SQL Server (strict TDS 8.0 only)" {
		t.Errorf("service = %q", report.Service)
	}
	supported := map[string]bool{}
	for _, version := range report.MSSQLStrict.ProtocolVersions {
		supported[version.Version] = version.Supported
	}
	if !supported["TLS 1.3"] {
		t.Errorf("versions = %v, want TLS 1.3 supported", supported)
	}
	foundNote := false
	for _, note := range report.MSSQLStrict.Notes {
		if strings.Contains(note, "TDS 7.x") && strings.Contains(note, "force strict encryption") {
			foundNote = true
		}
	}
	if !foundNote {
		t.Errorf("no note about TDS 7.x being refused: %v", report.MSSQLStrict.Notes)
	}
}

func TestServiceLabel(t *testing.T) {
	tests := []struct {
		protocol, startTLS, port string
		want                     string
		wantGuess                bool
	}{
		{"ssh", "", "22", "SSH", false},
		{"ike", "", "500", "IKE / IPsec VPN (UDP)", false},
		{"ike", "", "4500", "IKE / IPsec VPN with NAT traversal (UDP)", false},
		{ProtocolTLS, "", "636", "LDAPS (TLS)", true},
		{ProtocolTLS, "", "3269", "LDAPS (TLS, Global Catalog)", true},
		{ProtocolTLS, "", "5986", "WinRM over HTTPS (TLS)", true},
		{ProtocolTLS, "", "2484", "Oracle Database TCPS (TLS)", true},
		{"oracle", "", "1521", "Oracle Database (Oracle Net, no TLS)", false},
		{"pptp", "", "1723", "PPTP VPN", false},
		{ProtocolTLS, "", "12345", "TLS", false},
		{ProtocolTLS, starttls.RDP, "3389", "RDP (TLS)", false},
		{ProtocolTLS, starttls.MSSQL, "1433", "SQL Server (TLS inside TDS)", false},
		{ProtocolTLS, starttls.LDAP, "389", "LDAP (StartTLS)", false},
		// STARTTLS wins over the port table: the negotiation is certain.
		{ProtocolTLS, starttls.SMTP, "465", "SMTP (STARTTLS)", false},
	}
	for _, test := range tests {
		got, guess := serviceLabel(test.protocol, test.startTLS, test.port)
		if got != test.want || guess != test.wantGuess {
			t.Errorf("serviceLabel(%q, %q, %q) = %q, %v; want %q, %v",
				test.protocol, test.startTLS, test.port, got, guess, test.want, test.wantGuess)
		}
	}
}
