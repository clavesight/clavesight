package starttls

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// ber writes one LDAP item whose contents are under 128 bytes.
func ber(tag byte, contents ...byte) string {
	return string(append([]byte{tag, byte(len(contents))}, contents...))
}

// ldapAnswer is a StartTLS answer with these three parts.
func ldapAnswer(number, response string) string {
	return ber(berSequence, []byte(number+response)...)
}

// rdpAnswer is a connection confirm with this negotiation answer.
func rdpAnswer(kind, value byte) string {
	return "\x03\x00\x00\x13\x0e\xd0\x00\x00\x00\x00\x00" + string([]byte{kind, 0, 8, 0, value, 0, 0, 0})
}

// TestAnswersInFull has every way each protocol can end, by what the server
// sends (all at once, as a server that ignores us could). A want of "" means
// it agrees.
func TestAnswersInFull(t *testing.T) {
	one := ber(berInteger, 1)
	tds := func(status byte, content string) string {
		return string([]byte{4, status, 0, byte(tdsHeaderSize + len(content)), 0, 0, 1, 0}) + content
	}
	features := "<stream:features><starttls/></stream:features>"
	for _, test := range []struct{ name, protocol, sent, want string }{
		{"unknown protocol", "gopher", "", "not supported for protocol"},

		{"agrees", LDAP, ldapAnswer(one, ber(ldapExtendedResponse, 10, 1, 0)), ""},
		{"known refusal", LDAP, ldapAnswer(one, ber(ldapExtendedResponse, 10, 1, 52)), "result code 52: unavailable"},
		{"other refusal", LDAP, ldapAnswer(one, ber(ldapExtendedResponse, 10, 1, 80)), "result code 80: see RFC 4511"},
		{"not a message", LDAP, ber(0x31, 1), "not answer with an LDAP message"},
		{"no number", LDAP, ldapAnswer(ber(4, 1), ber(ldapExtendedResponse, 10, 1, 0)), "no message number"},
		{"other response", LDAP, ldapAnswer(one, ber(0x61, 10, 1, 0)), "not an extended response"},
		{"no result code", LDAP, ldapAnswer(one, ber(ldapExtendedResponse, 2, 1, 0)), "no result code"},
		{"long result code", LDAP, ldapAnswer(one, ber(ldapExtendedResponse, 10, 2, 0, 0)), "no result code"},
		{"endless length", LDAP, "\x30\x80", "unsupported BER length"},
		{"length in 5 bytes", LDAP, "\x30\x85\x00\x00\x00\x00\x01x", "unsupported BER length"},
		{"huge", LDAP, "\x30\x83\x01\x00\x01", "too long"},
		{"huge in 4 bytes", LDAP, "\x30\x84\xff\xff\xff\xff", "too long"},

		{"picks TLS", RDP, rdpAnswer(2, 1), ""},
		{"picks CredSSP", RDP, rdpAnswer(2, 2), ""},
		{"picks its own security", RDP, rdpAnswer(2, 0), "standard RDP security"},
		{"picks something new", RDP, rdpAnswer(2, 64), "unknown security method 64"},
		{"known failure", RDP, rdpAnswer(3, 3), "no certificate for TLS"},
		{"other failure", RDP, rdpAnswer(3, 77), "failure code 77"},
		{"unknown answer", RDP, rdpAnswer(9, 1), "unknown RDP negotiation answer (type 9)"},
		{"not RDP", RDP, "\x04\x00\x00\x13", "not answer with an RDP message"},
		{"length too small", RDP, "\x03\x00\x00\x03", "invalid length"},
		{"length too big", RDP, "\x03\x00\x04\x01" + strings.Repeat("x", 1021), "invalid length"},
		{"too old for TLS", RDP, "\x03\x00\x00\x0b\x06\xd0\x00\x00\x00\x00\x00", "no security negotiation"},

		{"agrees", MSSQL, string(tdsPreLoginReply(tdsEncryptOn)), ""},
		{"in two packets", MSSQL, tds(0, "\x01\x00\x06\x00\x01") + tds(tdsEndOfMessage, "\xff\x01"), ""},
		{"no encryption setting", MSSQL, tds(tdsEndOfMessage, "\x00\x00\x06\x00\x01\xff\x01"), "no encryption setting"},
		{"setting after the end", MSSQL, tds(tdsEndOfMessage, "\xff\x01\x00\x06\x00\x01\x01"), "no encryption setting"},
		{"setting of two bytes", MSSQL, tds(tdsEndOfMessage, "\x01\x00\x06\x00\x02\xff\x01\x01"), "no encryption setting"},
		{"setting outside", MSSQL, tds(tdsEndOfMessage, "\x01\x00\x07\x00\x01\xff\x01"), "no encryption setting"},
		{"impossible length", MSSQL, "\x04\x01\x00\x07\x00\x00\x01\x00", "impossible length (7)"},

		{"greeting too long", MySQL, "\x01\x00\x01\x00", "too long"},
		{"empty greeting", MySQL, "\x00\x00\x00\x00", "not a MySQL/MariaDB greeting"},
		{"greeting cut short", MySQL, "\x04\x00\x00\x00\x0a8.0", "greeting is too short"},
		{"error cut short", MySQL, "\x02\x00\x00\x00\xff\x10", "not a MySQL/MariaDB greeting"},

		{"both numbers", NNTP, "201 no posting\r\n382 go\r\n", ""},
		{"wrong greeting", NNTP, "400 closed\r\n", "greeting"},

		{"wrong greeting", IMAP, "* BYE full\r\n", "unexpected greeting"},
		{"wrong greeting", POP3, "-ERR busy\r\n", "unexpected greeting"},
		{"refuses", POP3, "+OK\r\n-ERR no\r\n", "refused STLS"},

		{"busy", SMTP, "421 later\r\n", "asked us to try again later"},
		{"codes without text", FTP, "220\r\n234\r\n", ""},
		{"short line", FTP, "22\r\n", `server replied "22"`},
		{"other code part-way", SMTP, "220 hi\r\n250-one\r\n550 two\r\n", `server replied "550 two"`},

		{"blank lines and names", IRC, "\r\n:irc.test\r\n:irc.test 670 me :go\r\n", ""},
		{"refuses", IRC, ":irc.test 691 me :no\r\n", "refused STARTTLS"},
		{"closes the link", IRC, "ERROR :Closing Link: [192.0.2.1] (Bye)\r\n", "refused STARTTLS"},
		{"too many connections", IRC, "ERROR :Closing Link: [192.0.2.1] (Too many unknown connections from your IP)\r\n", "turned this computer's address away"},
		{"too fast", IRC, "ERROR :Closing Link: [192.0.2.1] (Throttled: Reconnecting too fast)\r\n", "turned this computer's address away"},

		{"agrees, element unfinished", XMPP, features + "<proceed xmlns='x'/>", ""},
		{"refuses", XMPP, features + "<failure", "refused STARTTLS"},
		{"does not offer it", XMPP, "<stream:features></stream:features>", "does not offer STARTTLS"},
		{"does not host the domain", XMPP, "<stream:error><host-unknown/></stream:error></stream:stream>", "refused the stream for domain"},

		{"sends more than it should", LDAP, ldapAnswer(one, ber(ldapExtendedResponse, 10, 1, 0)) + "x", "unexpected data"},
	} {
		// The replies that end the conversation are all there is, so a server
		// that agrees must leave nothing over.
		_, err := Negotiate(&replayConn{reply: bytes.NewReader([]byte(test.sent))}, test.protocol, "xmpp.test")
		if (err == nil) != (test.want == "") || (err != nil && !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s, %s: %v, want %q", test.protocol, test.name, err, test.want)
		}
		if busy := errors.Is(err, ErrServerBusy); busy != (test.name == "busy") {
			t.Errorf("%s, %s: busy %v", test.protocol, test.name, busy)
		}
	}
	for _, domain := range []string{"", "a'b", "a<b", `a"b`, "a&b", "a>b"} {
		if _, err := Negotiate(&replayConn{reply: bytes.NewReader([]byte(features + "<proceed/>"))}, XMPP, domain); err == nil {
			t.Errorf("domain %q accepted", domain)
		}
	}
}

// TestMySQLGreetingsToTell: what is and is not taken for MySQL when the
// protocol is being detected.
func TestMySQLGreetingsToTell(t *testing.T) {
	for data, want := range map[string]struct {
		looks   bool
		version string
	}{
		"\x20\x00\x00\x00\x0a8.4.1\x00rest": {true, "8.4.1"},
		"\x20\x00\x00\x00\xff\x10\x04":      {true, ""},
		"\x20\x00\x00\x01\x0a8.4.1\x00":     {false, ""}, // not the first message
		"\x00\x00\x00\x00\x0a8.4.1\x00":     {false, ""},
		"\x01\x04\x00\x00\x0a8.4.1\x00":     {false, ""}, // 1025 bytes
		"\x20\x00\x00\x00\x0a\x00":          {false, ""}, // no version
		"\x20\x00\x00\x00\x0a8.\x1f1\x00":   {false, ""},
		"\x20\x00\x00\x00\x0a8.\x7f1\x00":   {false, ""},
		"\x20\x00\x00\x00\x0a8.4.1":         {false, ""}, // no end
		"\x04\x00\x00\x00\x0a8.4.1\x00":     {false, ""}, // the end is outside the message
		"\x20\x00\x00\x00\x098.4.1\x00":     {false, ""}, // protocol 9
		"\x20\x00\x00\x00":                  {false, ""},
	} {
		if looks, version := LooksLikeMySQL([]byte(data)); looks != want.looks || version != want.version {
			t.Errorf("%q: %v %q", data, looks, version)
		}
	}
}

func TestOnPort(t *testing.T) {
	if p, found := OnPort(143); !found || p.Name != IMAP {
		t.Errorf("port 143: %v %v", p.Name, found)
	}
	if p, found := OnPort(1); found {
		t.Errorf("port 1: %v", p.Name)
	}
}

// A scan stops at an IRC server that has turned it away, as at a MySQL one.
func TestIRCBlockIsABlock(t *testing.T) {
	if !errors.Is(ircBlocked("ERROR :Throttled"), ErrHostBlocked) || errors.Is(ircBlocked("x"), ErrServerBusy) {
		t.Error("not taken for a block")
	}
}
