package starttls

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

// agreeing has, for each protocol, all that a server sends when it agrees to
// start TLS.
func agreeing() map[string]string {
	mail := "220 mail.test\r\n250-mail.test\r\n250 STARTTLS\r\n220 go\r\n"
	stream := "<stream:features><starttls/></stream:features><proceed xmlns='x'/>"
	return map[string]string{
		SMTP: mail,
		LMTP: mail,
		// ProFTPD's welcome message: the lines between have no code.
		FTP:        "220-Welcome\r\n Authorised users only\r\n\r\n220 ProFTPD Server\r\n234 go\r\n",
		IMAP:       "* OK hello\r\n* something else\r\na1 OK go\r\n",
		POP3:       "+OK hello\r\n+OK go\r\n",
		NNTP:       "200 hello\r\n382 go\r\n",
		Sieve:      "\"STARTTLS\"\r\nOK \"hello\"\r\nOK \"go\"\r\n",
		IRC:        "PING :1\r\n:irc.test NOTICE * :hello\r\n:irc.test 670 me :go\r\n",
		LDAP:       ldapAnswer(ber(berInteger, 1), ber(ldapExtendedResponse, 10, 1, 0)),
		RDP:        rdpAnswer(2, 1),
		Postgres:   "S",
		MySQL:      string(mysqlGreeting()),
		MSSQL:      string(tdsPreLoginReply(tdsEncryptOn)),
		XMPP:       stream,
		XMPPServer: stream,
	}
}

// asking has, for each protocol, all that a client
// sends to ask for TLS.
var asking = map[string]string{
	SMTP:       "HELO a\r\nEHLO a\r\nNOOP\r\nMAIL\r\nSTARTTLS\r\n",
	IMAP:       "1 CAPABILITY\r\n2 NOOP\r\n3 LIST\r\n4 STARTTLS\r\n",
	POP3:       "CAPA\r\nNOOP\r\nLIST\r\nSTLS\r\n",
	FTP:        "FEAT\r\nNOOP\r\nLIST\r\nAUTH TLS\r\n",
	LMTP:       "EHLO a\r\nLHLO a\r\nNOOP\r\nMAIL\r\nSTARTTLS\r\n",
	NNTP:       "CAPABILITIES\r\nMODE READER\r\nLIST\r\nSTARTTLS\r\n",
	Sieve:      "CAPABILITY\r\nNOOP\r\nAUTHENTICATE \"PLAIN\" {3+}\r\nabc\r\nSTARTTLS\r\n",
	IRC:        "CAP LS 302\r\nNICK a\r\nUSER a 0 * :a\r\nPING 1\r\nCAP REQ :tls\r\nJOIN #a\r\nSTARTTLS\r\n",
	XMPPServer: "<?xml version='1.0'?><stream:stream xmlns='jabber:server' to='chat.test'><starttls xmlns='x'/>",
	XMPP:       "<?xml version='1.0'?><stream:stream to='chat.test'><starttls xmlns='x'/>",
	LDAP:       string(ldapStartTLSRequest),
	RDP:        rdpRequest("Cookie: mstshash=me\r\n", 3),
	Postgres:   postgresRequest(8, postgresGSSENCRequestCode) + postgresRequest(8, postgresSSLRequestCode),
	MySQL:      string(mysqlSSLRequest),
	MSSQL:      string(tdsPreLoginRequest),
}

// brokenConn is a connection that says what it is given, then ends, and on
// which only so many writes work.
type brokenConn struct {
	replayConn
	writes int // how many more work
	sent   bytes.Buffer
}

var errBroken = errors.New("the connection broke")

func (c *brokenConn) Write(data []byte) (int, error) {
	if c.writes == 0 {
		return 0, errBroken
	}
	c.writes--
	return c.sent.Write(data)
}

func newBrokenConn(says string, writes int) *brokenConn {
	return &brokenConn{replayConn: replayConn{reply: bytes.NewReader([]byte(says))}, writes: writes}
}

// TestCutShortAnywhere: whichever byte a conversation ends after, as either
// side, the reason given is that it ended, and not something the other side
// never said.
func TestCutShortAnywhere(t *testing.T) {
	check := func(side, protocol, says string, play func(net.Conn) error) {
		for length := range len(says) {
			err := play(newBrokenConn(says[:length], 100))
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("%s, %s, after %q: %v", side, protocol, says[:length], err)
			}
		}
		if err := play(newBrokenConn(says, 100)); err != nil {
			t.Errorf("%s, %s, in full: %v", side, protocol, err)
		}
	}
	servers := agreeing()
	for _, p := range Protocols() {
		check("server", p.Name, servers[p.Name], func(conn net.Conn) error {
			_, err := Negotiate(conn, p.Name, "chat.test")
			return err
		})
		check("client", p.Name, asking[p.Name], func(conn net.Conn) error {
			_, err := Accept(conn, bufio.NewReader(conn), p.Name)
			return err
		})
	}
}

// TestCannotSend: whichever message cannot be sent, that is the reason given.
func TestCannotSend(t *testing.T) {
	check := func(side, protocol, says string, play func(net.Conn) error) {
		whole := newBrokenConn(says, 100)
		if err := play(whole); err != nil {
			t.Fatalf("%s, %s: %v", side, protocol, err)
		}
		for writes := range 100 - whole.writes {
			if err := play(newBrokenConn(says, writes)); !errors.Is(err, errBroken) {
				t.Errorf("%s, %s, %d messages sent: %v", side, protocol, writes, err)
			}
		}
	}
	servers := agreeing()
	for _, p := range Protocols() {
		check("client", p.Name, servers[p.Name], func(conn net.Conn) error {
			_, err := Negotiate(conn, p.Name, "chat.test")
			return err
		})
		check("server", p.Name, asking[p.Name], func(conn net.Conn) error {
			_, err := Accept(conn, bufio.NewReader(conn), p.Name)
			return err
		})
	}
}

// TestFTPReplies: text between the first and last lines of a reply may be
// anything but another reply.
func TestFTPReplies(t *testing.T) {
	for reply, want := range map[string]string{
		"220-hi\r\nanything\r\nall are welcome\r\n12 users\r\n1234 files\r\n220 ready\r\n": "",
		"220-hi\r\n220-more\r\n220\r\n":                "",
		"220-hi\r\n500 no\r\n":                         `server replied "500 no"`,
		"220-hi\r\n500-no\r\n":                         `server replied "500-no"`,
		"220-hi\r\n500\r\n":                            `server replied "500"`,
		"hello\r\n220 hi\r\n":                          `server replied "hello"`,
		"220-hi\r\n421 full\r\n":                       "try again later",
		"220-hi\r\n" + strings.Repeat("more\r\n", 100): "too long",
	} {
		_, err := readNumberedReply(bufio.NewReader(strings.NewReader(reply)), "220")
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", reply, err, want)
		}
	}
}

// TestBinaryAnswers: what a client is told, byte for byte where only a real
// client would notice a mistake.
func TestBinaryAnswers(t *testing.T) {
	// RDP: "TLS required" (failure code 1).
	_, _, told := playClient(t, RDP, rdpRequest("", 0))
	if want := "\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x03\x00\x08\x00\x01\x00\x00\x00"; told != want {
		t.Errorf("RDP failure % x", told)
	}

	// MySQL's greeting, read by its published layout (protocol version 10).
	packet := mysqlGreeting()
	content := packet[4:]
	if int(packet[0]) != len(content) || packet[1]|packet[2]|packet[3] != 0 || content[0] != 10 {
		t.Fatalf("header % x", packet[:5])
	}
	version, rest, _ := bytes.Cut(content[1:], []byte{0})
	if string(version) != mysqlServerVersion {
		t.Errorf("version %q", version)
	}
	if binary.LittleEndian.Uint32(rest) != 1 { // the connection's number
		t.Errorf("number % x", rest[:4])
	}
	rest = rest[4+8:] // and the first part of the challenge
	const fixed = 1 + 2 + 1 + 2 + 2 + 1 + 10
	if want := "\x00\xff\xff\x21\x02\x00\xff\x01\x15" + strings.Repeat("\x00", 10); string(rest[:fixed]) != want {
		t.Errorf("fixed part % x", rest[:fixed])
	}
	if challenge := rest[fixed : fixed+13]; bytes.IndexByte(challenge, 0) != 12 { // 21 bytes in all, less the first 8
		t.Errorf("challenge %q", challenge)
	}
	if plugin := rest[fixed+13:]; string(plugin) != "mysql_native_password\x00" {
		t.Errorf("plugin %q", plugin)
	}
}

// TestDatabaseClients: what each says is recorded in words.
func TestDatabaseClients(t *testing.T) {
	tds := func(options string) string {
		return string([]byte{tdsPreLogin, tdsEndOfMessage, 0, byte(tdsHeaderSize + len(options)), 0, 0, 1, 0}) + options
	}
	encryption := func(setting string) string { return "\x01\x00\x06\x00\x01\xff" + setting }
	for _, test := range []struct{ name, protocol, says, want, wantError string }{
		{"with a version", MSSQL, string(tdsPreLoginRequest), "client: SQL Server pre-login, encryption on, client version 16.0.0", ""},
		{"no version", MSSQL, tds(encryption("\x03")), "client: SQL Server pre-login, encryption required", ""},
		{"short version", MSSQL, tds("\x00\x00\x0b\x00\x02\x01\x00\x0d\x00\x01\xff\x10\x00\x00"), "client: SQL Server pre-login, encryption off (TLS for the login only)", ""},
		{"new setting", MSSQL, tds(encryption("\x07")), "client: SQL Server pre-login, encryption 0x07", ""},
		{"without encryption", MSSQL, tds(encryption("\x02")), "client: SQL Server pre-login, encryption not supported", "does not support encryption"},
		{"setting of two bytes", MSSQL, tds("\x01\x00\x06\x00\x02\xff\x01\x01"), "", "no encryption setting"},
		{"no setting", MSSQL, tds("\xff"), "", "no encryption setting"},

		{"asks for TLS", MySQL, string(mysqlSSLRequest), "client: MySQL SSLRequest (capability flags 0x00008a00)", ""},
		{"too short", MySQL, "\x03\x00\x00\x01\x00\x8a\x00", "", "too short"},
		{"logs in", MySQL, "\x20\x00\x00\x01\x00\x82" + strings.Repeat("\x00", 30), "client: MySQL login without asking for TLS", "without asking for TLS"},
		{"logs in, though it knows TLS", MySQL, "\x21\x00\x00\x01\x00\x8a" + strings.Repeat("\x00", 31), "client: MySQL login without asking for TLS", "without asking for TLS"},

		{"TLS at once", MSSQL, "\x16\x03\x01", "client: started TLS straight away, without the mssql exchange", ""},
		{"asks for TLS", XMPP, asking[XMPP], "server: <proceed/>", ""},
		{"asks for TLS", XMPP, asking[XMPP], "client: <starttls/>", ""},
		{"asks for TLS", XMPP, asking[XMPP], `client: opened an XMPP stream for domain "chat.test"`, ""},
	} {
		accepted, err, _ := playClient(t, test.protocol, test.says)
		if (err == nil) != (test.wantError == "") || err != nil && !strings.Contains(err.Error(), test.wantError) {
			t.Errorf("%s, %s: %v, want %q", test.protocol, test.name, err, test.wantError)
		}
		if test.want != "" && !strings.Contains("\n"+strings.Join(accepted.Transcript, "\n")+"\n", "\n"+test.want+"\n") {
			t.Errorf("%s, %s: %q, want %q", test.protocol, test.name, accepted.Transcript, test.want)
		}
	}
}

// TestOddRequests: requests whose parts look like something else.
func TestOddRequests(t *testing.T) {
	// The StartTLS name in a request that is not an extended one, and in an
	// extended one's other field.
	name := []byte(ber(0x80, []byte(ldapStartTLSName)...))
	other := []byte(ber(0x81, []byte(ldapStartTLSName)...))
	for _, request := range []string{ber(0x63, name...), ber(0x77, other...), ber(0x77)} {
		says := ber(berSequence, []byte(ber(berInteger, 1)+request)...)
		if _, err, _ := playClient(t, LDAP, says); err == nil {
			t.Errorf("LDAP % x taken for StartTLS", says)
		}
	}
	for name, body := range map[string]string{
		"a cookie without an end":         "Cookie: me\x01\x00\x08\x00\x03\x00\x00\x00",
		"not a negotiation request":       "\x02\x00\x08\x00\x03\x00\x00\x00",
		"text that is not a cookie":       "Hello:\r\n\x01\x00\x08\x00\x03\x00\x00\x00",
		"a negotiation request cut short": "\x01\x00\x08\x00\x03\x00\x00",
	} {
		content := "\x0e\xe0\x00\x00\x00\x00\x00" + body
		if _, err, _ := playClient(t, RDP, "\x03\x00\x00"+string([]byte{byte(4 + len(content))})+content); err == nil || !strings.Contains(err.Error(), "only standard RDP security") {
			t.Errorf("RDP, %s: %v", name, err)
		}
	}
	if _, err, _ := playClient(t, RDP, "\x03\x00\x04\x01\x0e\xe0"+strings.Repeat("\x00", 1019)); err == nil || !strings.Contains(err.Error(), "did not send an RDP") {
		t.Errorf("RDP, too long: %v", err)
	}
}

// TestTDSPackets: each packet has the type of a pre-login message, and a
// number one higher than the last. One that cannot be sent is an error.
func TestTDSPackets(t *testing.T) {
	conn := newBrokenConn("", 100)
	if _, err := newTDSConn(conn).Write(make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	sent := conn.sent.Bytes()
	for number := byte(1); number <= 2; number++ {
		if len(sent) < 8 || sent[0] != tdsPreLogin || sent[6] != number {
			t.Fatalf("packet %d: % x", number, sent[:min(8, len(sent))])
		}
		sent = sent[binary.BigEndian.Uint16(sent[2:]):]
	}
	if len(sent) != 0 {
		t.Errorf("%d bytes more", len(sent))
	}
	if _, err := newTDSConn(newBrokenConn("", 1)).Write(make([]byte, 5000)); !errors.Is(err, errBroken) {
		t.Errorf("cannot send: %v", err)
	}
}

// TestLDAPAnswer: the answer names the request's own number, and the
// operation, which some clients check.
func TestLDAPAnswer(t *testing.T) {
	_, err, told := playClient(t, LDAP, ber(berSequence, []byte(ber(berInteger, 7)+ber(0x77, []byte(ber(0x80, []byte(ldapStartTLSName)...))...))...))
	want := ber(berSequence, []byte(ber(berInteger, 7)+ber(ldapExtendedResponse, []byte("\x0a\x01\x00\x04\x00\x04\x00"+ber(0x8a, []byte(ldapStartTLSName)...))...))...)
	if err != nil || told != want {
		t.Errorf("%v, told % x, want % x", err, told, want)
	}
}

// TestDamagedAnswers: parts that claim to be longer than what holds them.
func TestDamagedAnswers(t *testing.T) {
	number, long := ber(berInteger, 1), "\x30\x7f"
	for says, want := range map[string]string{
		ldapAnswer("\x02\x7f", ""):                                      "no message number",
		ldapAnswer(number, "\x78\x7f"):                                  "not an extended response",
		ldapAnswer(number, ber(ldapExtendedResponse, berEnumerated, 9)): "no result code",
		long + string(make([]byte, 0)):                                  "EOF",
	} {
		if _, err := Negotiate(newBrokenConn(says, 100), LDAP, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("% x: %v, want %q", says, err, want)
		}
	}
	// A SQL Server message may be of 64 KB and no more.
	packet := "\x04\x00\xff\xff\x00\x00\x01\x00" + strings.Repeat("\xff", 65535-tdsHeaderSize)
	if _, err := Negotiate(newBrokenConn(packet+packet, 100), MSSQL, ""); !errors.Is(err, errTooLong) {
		t.Errorf("SQL Server, too long: %v", err)
	}
}
