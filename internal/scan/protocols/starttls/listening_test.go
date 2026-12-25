package starttls

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// playClient sends everything a client says at once, and gives what Accept made
// of it and what the client was told.
func playClient(t *testing.T, protocol, says string) (*Accepted, error, string) {
	t.Helper()
	client, server := loopbackPair(t)
	if _, err := io.WriteString(client, says); err != nil {
		t.Fatal(err)
	}
	_ = client.(*net.TCPConn).CloseWrite()
	accepted, err := Accept(server, bufio.NewReader(server), protocol)
	server.Close()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	told, _ := io.ReadAll(client)
	return accepted, err, string(told)
}

// postgresRequest is a request with only a code.
func postgresRequest(length, code uint32) string {
	return string(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, length), code))
}

// rdpRequest is a connection request offering security methods.
func rdpRequest(cookie string, methods byte) string {
	body := "\x0e\xe0\x00\x00\x00\x00\x00" + cookie + "\x01\x00\x08\x00" + string([]byte{methods}) + "\x00\x00\x00"
	return "\x03\x00\x00" + string([]byte{byte(4 + len(body))}) + body
}

// What ManageSieve clients are greeted with, and IRC clients told in the end.
var sieveGreeting = []string{`server: "IMPLEMENTATION" "clavesight"`, `server: "SASL" ""`, `server: "SIEVE" "fileinto"`,
	`server: "STARTTLS"`, `server: "VERSION" "1.0"`, `server: OK "clavesight ready"`}

const ircGoAhead = "server: :clavesight 670 * :STARTTLS successful, go ahead with TLS handshake"

// TestConversations checks the whole of what is said and recorded for each
// thing a client may do before it asks for TLS.
func TestConversations(t *testing.T) {
	ldap := func(request string) string { return ber(berSequence, []byte(ber(berInteger, 7)+request)...) }
	for name, test := range map[string]struct {
		protocol, says string
		wantError      string   // "" if TLS follows
		transcript     []string // what the client said, and the last answer
	}{
		"SMTP": {"smtp", "HELO a\r\nEHLO a\r\nNOOP\r\nRSET\r\nMAIL FROM:<a>\r\nstarttls\r\n", "", []string{
			"server: 220 clavesight ESMTP ready", "client: HELO a", "server: 250 clavesight", "client: EHLO a", "server: 250-clavesight", "server: 250 STARTTLS",
			"client: NOOP", "server: 250 OK", "client: RSET", "server: 250 OK", "client: MAIL FROM:<a>", "server: 530 5.7.0 Must issue a STARTTLS command first",
			"client: starttls", "server: 220 Ready to start TLS"}},
		"IMAP": {"imap", "1 capability\r\n2 NOOP\r\n3 SELECT inbox\r\n4 STARTTLS\r\n", "", []string{
			"server: * OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] clavesight ready", "client: 1 capability",
			"server: * CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED", "server: 1 OK CAPABILITY completed", "client: 2 NOOP", "server: 2 OK NOOP completed",
			"client: 3 SELECT inbox", "server: 3 BAD Use STARTTLS first", "client: 4 STARTTLS", "server: 4 OK Begin TLS negotiation now"}},
		"IMAP leaving": {"imap", "1 LOGOUT\r\n", "said goodbye", []string{
			"server: * OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] clavesight ready", "client: 1 LOGOUT", "server: * BYE clavesight logging out", "server: 1 OK LOGOUT completed"}},
		"POP3": {"pop3", "CAPA\r\nNOOP\r\nPASS secret\r\nSTLS\r\n", "", []string{
			"server: +OK clavesight ready", "client: CAPA", "server: +OK Capability list follows", "server: STLS", "server: .", "client: NOOP", "server: +OK",
			"client: PASS (hidden)", "server: -ERR Command not permitted before STLS", "client: STLS", "server: +OK Begin TLS negotiation"}},
		"POP3 leaving": {"pop3", "QUIT\r\n", "said goodbye", []string{"server: +OK clavesight ready", "client: QUIT", "server: +OK Bye"}},
		"FTP": {"ftp", "FEAT\r\nNOOP\r\nUSER me\r\nAUTH TLS-C\r\n", "", []string{
			"server: 220 clavesight FTP ready", "client: FEAT", "server: 211-Features:", "server:  AUTH TLS", "server: 211 End", "client: NOOP", "server: 200 OK",
			"client: USER me", "server: 530 Please use AUTH TLS first", "client: AUTH TLS-C", "server: 234 AUTH TLS successful"}},
		"FTP the old way": {"ftp", "AUTH SSL\r\n", "", []string{"server: 220 clavesight FTP ready", "client: AUTH SSL", "server: 234 AUTH TLS successful"}},
		"FTP leaving":     {"ftp", "QUIT\r\n", "said goodbye", []string{"server: 220 clavesight FTP ready", "client: QUIT", "server: 221 Bye"}},
		"LMTP": {"lmtp", "EHLO a\r\nLHLO a\r\nSTARTTLS\r\n", "", []string{
			"server: 220 clavesight LMTP ready", "client: EHLO a", "server: 530 5.7.0 Must issue a STARTTLS command first",
			"client: LHLO a", "server: 250-clavesight", "server: 250 STARTTLS", "client: STARTTLS", "server: 220 Ready to start TLS"}},
		"NNTP": {"nntp", "MODE READER\r\nCAPABILITIES\r\nAUTHINFO USER me\r\nAUTHINFO SASL PLAIN c2VjcmV0\r\nstarttls\r\n", "", []string{
			"server: 200 clavesight ready", "client: MODE READER", "server: 200 clavesight ready",
			"client: CAPABILITIES", "server: 101 Capability list:", "server: VERSION 2", "server: READER", "server: STARTTLS", "server: .",
			"client: AUTHINFO (hidden)", "server: 483 Use STARTTLS first", "client: AUTHINFO (hidden)", "server: 483 Use STARTTLS first",
			"client: starttls", "server: 382 Continue with TLS negotiation"}},
		"NNTP leaving": {"nntp", "QUIT\r\n", "said goodbye", []string{"server: 200 clavesight ready", "client: QUIT", "server: 205 Bye"}},
		"ManageSieve": {"managesieve", "NOOP\r\nLISTSCRIPTS\r\nSTARTTLS\r\n", "", append(slices.Clone(sieveGreeting),
			"client: NOOP", `server: OK "NOOP completed"`, "client: LISTSCRIPTS", `server: NO "Use STARTTLS first"`,
			"client: STARTTLS", `server: OK "Begin TLS negotiation now"`)},
		"ManageSieve login": {"managesieve", "AUTHENTICATE \"PLAIN\" {6+}\r\nsecret\r\nPUTSCRIPT {3+}\r\na\r\n {4}\r\nb\r\nc\r\nSTARTTLS\r\n", "", append(slices.Clone(sieveGreeting),
			"client: AUTHENTICATE (hidden)", `server: NO "Use STARTTLS first"`, "client: PUTSCRIPT {3+}", `server: NO "Use STARTTLS first"`,
			"client: STARTTLS", `server: OK "Begin TLS negotiation now"`)},
		"ManageSieve, much to skip": {"managesieve", "AUTHENTICATE \"PLAIN\" {99999999+}\r\nsecret\r\n", errTooLong.Error(), append(slices.Clone(sieveGreeting),
			"client: AUTHENTICATE (hidden)")},
		"ManageSieve, only a brace": {"managesieve", "HAVESPACE a}\r\nLOGOUT\r\n", "said goodbye", append(slices.Clone(sieveGreeting),
			"client: HAVESPACE a}", `server: NO "Use STARTTLS first"`, "client: LOGOUT", `server: OK "Logout completed"`)},
		"IRC at once": {"irc", "STARTTLS\r\n", "", []string{"client: STARTTLS", ircGoAhead}},
		"IRC by capability": {"irc", "CAP LS 302\r\nPASS secret\r\nNICK me\r\nUSER me 0 * :Me\r\nCAP REQ :sasl\r\nCAP REQ :tls\r\nPING 5\r\nJOIN #a\r\nSTARTTLS\r\n", "", []string{
			"client: CAP LS 302", "server: :clavesight CAP * LS :tls", "client: PASS (hidden)", "client: NICK me", "client: USER me 0 * :Me",
			"client: CAP REQ :sasl", "server: :clavesight CAP * NAK :sasl", "client: CAP REQ :tls", "server: :clavesight CAP * ACK :tls",
			"client: PING 5", "server: :clavesight PONG clavesight 5", "client: JOIN #a", "server: :clavesight 451 * :Use STARTTLS first",
			"client: STARTTLS", ircGoAhead}},
		"IRC login": {"irc", "NICK me\r\nUSER me 0 * :Me\r\n", "did not ask for TLS", []string{
			"client: NICK me", "client: USER me 0 * :Me", "server: ERROR :Use STARTTLS first"}},
		"IRC, not interested": {"irc", "CAP LS\r\nNICK me\r\nUSER me 0 * :Me\r\nCAP END\r\n", "did not ask for TLS", []string{
			"client: CAP LS", "server: :clavesight CAP * LS :tls", "client: NICK me", "client: USER me 0 * :Me", "client: CAP END", "server: ERROR :Use STARTTLS first"}},
		"IRC leaving": {"irc", "QUIT\r\n", "said goodbye", []string{"client: QUIT", "server: ERROR :Bye"}},
		"XMPP leaving": {"xmpp", "<?xml version='1.0'?><stream:stream xmlns='jabber:client' version='1.0'></stream:stream>", "said goodbye", []string{
			"client: opened an XMPP stream for domain (none)", "server: opened its stream, offering only STARTTLS (required)", "client: closed the stream"}},
		"LDAP login":             {"ldap", ldap(ber(0x60, 2, 1, 3)), "LDAP bind (login) request instead of StartTLS", []string{"client: LDAP bind (login) request"}},
		"LDAP, something else":   {"ldap", ldap(ber(0x4a, 1)), "request (tag 0x4a) instead", []string{"client: LDAP request (tag 0x4a)"}},
		"LDAP, another extended": {"ldap", ldap(ber(0x77, []byte(ber(0x80, '1', '.', '2'))...)), "extended request instead", []string{"client: LDAP extended request"}},
		"LDAP, not a message":    {"ldap", ber(berInteger, 1), "did not send an LDAP message", nil},
		"LDAP with no number":    {"ldap", ber(berSequence, 4, 1, 1), "no message number", nil},
		"LDAP with no request":   {"ldap", ldap(""), "has no request", nil},
		"RDP": {"rdp", rdpRequest("Cookie: mstshash=me\r\n", 1), "", []string{
			"client: RDP connection request, offering security methods 0x1", "server: RDP connection confirm, choosing " + rdpSecurityNames[rdpTLS]}},
		"RDP with network login": {"rdp", rdpRequest("", 3), "", []string{
			"client: RDP connection request, offering security methods 0x3", "server: RDP connection confirm, choosing " + rdpSecurityNames[rdpCredSSP]}},
		"RDP without TLS": {"rdp", rdpRequest("", 0), "only standard RDP security", []string{
			"client: RDP connection request, offering security methods 0x0", "server: RDP negotiation failure: TLS required"}},
		"RDP, not a request": {"rdp", "\x03\x00\x00\x0b\x06\xd0\x00\x00\x00\x00\x00", "did not send an RDP", nil},
		"RDP, wrong version": {"rdp", "\x04\x00\x00\x0b\x06\xe0\x00\x00\x00\x00\x00", "did not send an RDP", nil},
		"RDP, too short":     {"rdp", "\x03\x00\x00\x0a\x06\xe0\x00\x00\x00\x00", "did not send an RDP", nil},
		"PostgreSQL, Kerberos first": {"postgres", postgresRequest(8, 80877104) + postgresRequest(8, 80877103), "", []string{
			"client: PostgreSQL GSSENCRequest (Kerberos encryption)", "server: N (no Kerberos encryption here)", "client: PostgreSQL SSLRequest", "server: S (go ahead with TLS)"}},
		"PostgreSQL login": {"postgres", postgresRequest(20, 3<<16), "without asking for TLS", []string{"client: PostgreSQL login (StartupMessage) without asking for TLS"}},
		"PostgreSQL 18 login": {"postgres", postgresRequest(20, 3<<16+2), "without asking for TLS", []string{
			"client: PostgreSQL login (StartupMessage) without asking for TLS"}},
		"PostgreSQL, unknown": {"postgres", postgresRequest(9, 80877103), "unknown PostgreSQL request", nil},
		"PostgreSQL, only Kerberos": {"postgres", strings.Repeat(postgresRequest(8, 80877104), 3), "did not ask for TLS", slices.Repeat([]string{
			"client: PostgreSQL GSSENCRequest (Kerberos encryption)", "server: N (no Kerberos encryption here)"}, 3)},
	} {
		accepted, err, told := playClient(t, test.protocol, test.says)
		if test.wantError == "" && err != nil || test.wantError != "" && (err == nil || !strings.Contains(err.Error(), test.wantError)) {
			t.Errorf("%s: error %v, want %q", name, err, test.wantError)
		}
		if !slices.Equal(accepted.Transcript, test.transcript) {
			t.Errorf("%s:\n got %q\nwant %q", name, accepted.Transcript, test.transcript)
		}
		// In the text protocols the client is told just what is recorded.
		if slices.Contains([]string{"smtp", "lmtp", "imap", "pop3", "ftp", "nntp", "managesieve", "irc"}, test.protocol) {
			said := ""
			for _, line := range accepted.Transcript {
				if text, server := strings.CutPrefix(line, "server: "); server {
					said += text + "\r\n"
				}
			}
			if told != said {
				t.Errorf("%s: told %q, recorded %q", name, told, said)
			}
		}
	}
}

// TestTooManyCommands: a client that never asks for TLS is not kept.
func TestTooManyCommands(t *testing.T) {
	for protocol, command := range map[string]string{"smtp": "NOOP\r\n", "imap": "1 NOOP\r\n", "pop3": "NOOP\r\n", "ftp": "NOOP\r\n",
		"lmtp": "NOOP\r\n", "nntp": "LIST\r\n"} {
		accepted, err, _ := playClient(t, protocol, strings.Repeat(command, maxCommands+5))
		if err == nil || !strings.Contains(err.Error(), "did not ask for TLS") || len(accepted.Transcript) != 1+2*maxCommands {
			t.Errorf("%s: %v after %d lines", protocol, err, len(accepted.Transcript))
		}
	}
}

// TestPasswordsNeverShown: whatever the user's name or password is.
func TestPasswordsNeverShown(t *testing.T) {
	for line, want := range map[string]string{
		"a1 LOGIN tls secret":  "a1 LOGIN (hidden)",
		"a1 login ssl secret":  "a1 login (hidden)",
		"PASS TLS":             "PASS (hidden)",
		"APOP ssl c4c9334bac":  "APOP (hidden)",
		"AUTH PLAIN c2VjcmV0":  "AUTH (hidden)",
		"AUTH TLS secret":      "AUTH (hidden)",
		"AUTH":                 "AUTH (hidden)",
		"AUTHINFO PASS secret": "AUTHINFO (hidden)",
		"AUTH TLS":             "AUTH TLS",
		"auth ssl":             "auth ssl",
		"EHLO laptop.internal": "EHLO laptop.internal",
		"":                     "",
	} {
		if got := hidePassword(line); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

// TestXMPPAnswer: the stream is answered in the client's namespace, and a
// domain that could break the answer is left out of it.
func TestXMPPAnswer(t *testing.T) {
	for opening, want := range map[string][]string{
		"<stream:stream xmlns='jabber:client' to='chat.test'>":       {"xmlns='jabber:client'", " from='chat.test'"},
		`<stream:stream xmlns="jabber:server" to="chat.test">`:       {"xmlns='jabber:server'", " from='chat.test'"},
		`<stream:stream xmlns="jabber:client" to="a'b&amp;">`:        {"xmlns='jabber:client'", "id='clavesight' version"},
		"<?xml version='1.0'?><stream:stream xmlns='jabber:client'>": {"xmlns='jabber:client'", "id='clavesight' version"},
	} {
		accepted, err, told := playClient(t, "xmpp", opening+"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
		if err != nil || !strings.HasSuffix(told, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>") {
			t.Errorf("%s: %v, told %q", opening, err, told)
		}
		// The namespace says which of the two protocols it is.
		if server := strings.Contains(opening, "jabber:server"); server != (accepted.Protocol == XMPPServer) {
			t.Errorf("%s: taken for %s", opening, accepted.Protocol)
		}
		for _, text := range want {
			if !strings.Contains(told, text) {
				t.Errorf("%s: no %q in %q", opening, text, told)
			}
		}
	}
}
