package starttls

// This file, server_more.go and server_binary.go are the server side of STARTTLS, for
// listening mode (clavesight listen). Negotiate (starttls.go) plays the
// client to scan a server; Accept plays the server, so that a client that
// starts in plain text gets as far as sending its TLS ClientHello, which
// the TLS package then reads.
//
// clavesight only plays each server far enough for that: it greets the
// client, says it supports STARTTLS (and nothing else useful), answers
// the client's request to start TLS with "go ahead", and refuses any
// other command politely. No login is ever accepted.
//
// Everything said on both sides is recorded in a short transcript, which
// goes into the report so the reader can see what happened.
//
// This file has the text protocols SMTP, LMTP, IMAP, POP3, FTP and XMPP, and
// server_more.go NNTP, ManageSieve and IRC; server_binary.go has the binary
// ones (LDAP, RDP, PostgreSQL, MySQL/MariaDB and SQL Server).

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// serverName is the name clavesight gives itself in greetings.
const serverName = "clavesight"

// maxCommands is how many commands a client may send before asking for
// TLS. Real clients ask within two or three.
const maxCommands = 20

// Accepted is the result of Accept.
type Accepted struct {
	// Reader and Writer carry the TLS handshake. They are the buffered
	// reader and the connection Accept was given, except for SQL Server,
	// whose handshake travels inside TDS packets (see mssql.go).
	Reader io.Reader
	Writer io.Writer

	// Protocol is the one the client turned out to speak: the one Accept was
	// given, or the other of the two XMPP ones.
	Protocol string

	// Transcript lists what each side said, in order, for example
	// "client: EHLO laptop" and "server: 250 STARTTLS". Binary messages
	// are described in words.
	Transcript []string

	// DirectTLS is true if the client skipped the plain-text part and
	// started TLS straight away (SQL Server strict encryption,
	// PostgreSQL direct TLS and the like).
	DirectTLS bool
}

// transcript records the conversation.
func (a *Accepted) client(text string) { a.Transcript = append(a.Transcript, "client: "+text) }
func (a *Accepted) server(text string) { a.Transcript = append(a.Transcript, "server: "+text) }

// Accept plays the server's side of a protocol's plain-text start, up to
// the point where the client is about to send its TLS ClientHello. reader
// must be the only reader of conn from now on (it may already hold bytes
// the caller peeked at). The result is never nil, so the transcript is
// there even if Accept fails.
func Accept(conn net.Conn, reader *bufio.Reader, protocol string) (*Accepted, error) {
	accepted := &Accepted{Reader: reader, Writer: conn, Protocol: protocol, Transcript: []string{}}

	p, found := Named(protocol)
	if !found {
		return accepted, fmt.Errorf("STARTTLS is not supported for protocol %q", protocol)
	}

	// Clients of the binary protocols speak first, and some can be set
	// to start with TLS straight away. A first byte of 22 is a TLS
	// handshake record. (Where the server greets, the client is waiting for
	// that, and must not be waited for.)
	if p.Greets == nil || p.clientFirst {
		if first, err := reader.Peek(1); err == nil && first[0] == 22 {
			accepted.DirectTLS = true
			accepted.client("started TLS straight away, without the " + protocol + " exchange")
			return accepted, nil
		}
	}

	if err := p.accept(conn, reader, accepted); err != nil {
		return accepted, fmt.Errorf("%s STARTTLS: %w", protocol, err)
	}
	if p.insidePackets {
		wrapped := newTDSConnWithReader(conn, reader)
		accepted.Reader, accepted.Writer = wrapped, wrapped
	}
	return accepted, nil
}

// errClientQuit means the client left without asking for TLS.
var errClientQuit = errors.New("the client said goodbye without asking for TLS")

// errNoTLSRequest means the client sent too many other commands.
var errNoTLSRequest = errors.New("the client did not ask for TLS")

// ---------------------------------------------------------------------------
// SMTP (RFC 5321, STARTTLS in RFC 3207) and LMTP (RFC 2033)
// ---------------------------------------------------------------------------

// acceptSMTP greets the client, offers STARTTLS in the EHLO answer, and
// answers STARTTLS with "220".
func acceptSMTP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	return acceptMail(conn, reader, a, "ESMTP", "EHLO")
}

// acceptLMTP is acceptSMTP for LMTP, which mail servers use to hand over mail
// for delivery. Only the client's hello has another name.
func acceptLMTP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	return acceptMail(conn, reader, a, "LMTP", "LHLO")
}

// acceptMail does the work of both, given what the greeting calls the protocol
// and the client's hello.
func acceptMail(conn net.Conn, reader *bufio.Reader, a *Accepted, protocol, hello string) error {
	if err := say(conn, a, "220 "+serverName+" "+protocol+" ready"); err != nil {
		return err
	}
	for i := 0; i < maxCommands; i++ {
		line, err := hear(reader, a)
		if err != nil {
			return err
		}
		command := strings.ToUpper(firstWord(line))
		switch command {
		case hello:
			err = say(conn, a, "250-"+serverName, "250 STARTTLS")
		case "HELO":
			// HELO is the old greeting, with no list of features, so
			// the client cannot learn about STARTTLS from it.
			err = say(conn, a, "250 "+serverName)
		case "STARTTLS":
			return say(conn, a, "220 Ready to start TLS")
		case "NOOP", "RSET":
			err = say(conn, a, "250 OK")
		case "QUIT":
			_ = say(conn, a, "221 Bye")
			return errClientQuit
		default:
			err = say(conn, a, "530 5.7.0 Must issue a STARTTLS command first")
		}
		if err != nil {
			return err
		}
	}
	return errNoTLSRequest
}

// ---------------------------------------------------------------------------
// IMAP (RFC 9051, STARTTLS in RFC 2595)
// ---------------------------------------------------------------------------

// imapCapabilities is what clavesight says it supports. LOGINDISABLED
// tells the client it cannot log in without TLS.
const imapCapabilities = "IMAP4rev1 STARTTLS LOGINDISABLED"

// acceptIMAP greets the client and answers "tag STARTTLS" with "tag OK".
//
// Every IMAP command starts with a tag chosen by the client, such as "a1",
// which the server repeats at the start of its final answer.
func acceptIMAP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	if err := say(conn, a, "* OK [CAPABILITY "+imapCapabilities+"] "+serverName+" ready"); err != nil {
		return err
	}
	for i := 0; i < maxCommands; i++ {
		line, err := hear(reader, a)
		if err != nil {
			return err
		}
		tag := firstWord(line)
		command := strings.ToUpper(firstWord(strings.TrimSpace(strings.TrimPrefix(line, tag))))
		switch command {
		case "CAPABILITY":
			err = say(conn, a, "* CAPABILITY "+imapCapabilities, tag+" OK CAPABILITY completed")
		case "STARTTLS":
			return say(conn, a, tag+" OK Begin TLS negotiation now")
		case "NOOP":
			err = say(conn, a, tag+" OK NOOP completed")
		case "LOGOUT":
			_ = say(conn, a, "* BYE "+serverName+" logging out", tag+" OK LOGOUT completed")
			return errClientQuit
		default:
			err = say(conn, a, tag+" BAD Use STARTTLS first")
		}
		if err != nil {
			return err
		}
	}
	return errNoTLSRequest
}

// ---------------------------------------------------------------------------
// POP3 (RFC 1939, STLS in RFC 2595)
// ---------------------------------------------------------------------------

// acceptPOP3 greets the client and answers STLS with "+OK".
func acceptPOP3(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	if err := say(conn, a, "+OK "+serverName+" ready"); err != nil {
		return err
	}
	for i := 0; i < maxCommands; i++ {
		line, err := hear(reader, a)
		if err != nil {
			return err
		}
		switch strings.ToUpper(firstWord(line)) {
		case "CAPA":
			// A list of capabilities, ended by a line holding a dot.
			err = say(conn, a, "+OK Capability list follows", "STLS", ".")
		case "STLS":
			return say(conn, a, "+OK Begin TLS negotiation")
		case "NOOP":
			err = say(conn, a, "+OK")
		case "QUIT":
			_ = say(conn, a, "+OK Bye")
			return errClientQuit
		default:
			err = say(conn, a, "-ERR Command not permitted before STLS")
		}
		if err != nil {
			return err
		}
	}
	return errNoTLSRequest
}

// ---------------------------------------------------------------------------
// FTP (RFC 959, AUTH TLS in RFC 4217)
// ---------------------------------------------------------------------------

// acceptFTP greets the client and answers "AUTH TLS" with "234".
func acceptFTP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	if err := say(conn, a, "220 "+serverName+" FTP ready"); err != nil {
		return err
	}
	for i := 0; i < maxCommands; i++ {
		line, err := hear(reader, a)
		if err != nil {
			return err
		}
		command := strings.ToUpper(line)
		switch {
		case command == "AUTH TLS" || command == "AUTH SSL" || command == "AUTH TLS-C":
			return say(conn, a, "234 AUTH TLS successful")
		case command == "FEAT":
			// A list of features: lines starting with a space.
			err = say(conn, a, "211-Features:", " AUTH TLS", "211 End")
		case command == "NOOP":
			err = say(conn, a, "200 OK")
		case command == "QUIT":
			_ = say(conn, a, "221 Bye")
			return errClientQuit
		default:
			err = say(conn, a, "530 Please use AUTH TLS first")
		}
		if err != nil {
			return err
		}
	}
	return errNoTLSRequest
}

// ---------------------------------------------------------------------------
// XMPP (RFC 6120 section 5)
// ---------------------------------------------------------------------------

// acceptXMPP reads the client's stream opening, answers with our own and a
// feature list offering only STARTTLS (marked required), and answers
// <starttls/> with <proceed/>.
func acceptXMPP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	// The opening may start with "<?xml ...?>", which also contains a
	// ">", so first find the start of the stream element, then its end.
	if _, err := readUntil(reader, "<stream:stream"); err != nil {
		return fmt.Errorf("reading the client's stream opening: %w", err)
	}
	opening, err := readUntil(reader, ">")
	if err != nil {
		return fmt.Errorf("reading the client's stream opening: %w", err)
	}
	domain := xmlAttribute(opening, "to")
	a.client("opened an XMPP stream for domain " + quoteOrNone(domain))

	// Answer in the same namespace: client-to-server (jabber:client) or
	// server-to-server (jabber:server).
	namespace := "jabber:client"
	a.Protocol = XMPP
	if xmlAttribute(opening, "xmlns") == "jabber:server" {
		namespace = "jabber:server"
		a.Protocol = XMPPServer
	}
	from := ""
	if domain != "" && !strings.ContainsAny(domain, "'<>&\"") {
		from = " from='" + domain + "'"
	}
	reply := "<?xml version='1.0'?><stream:stream xmlns='" + namespace + "' " +
		"xmlns:stream='http://etherx.jabber.org/streams' id='" + serverName + "'" + from + " version='1.0'>" +
		"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>"
	if _, err := io.WriteString(conn, reply); err != nil {
		return err
	}
	a.server("opened its stream, offering only STARTTLS (required)")

	request, err := readUntil(reader, "<starttls", "</stream:stream>")
	if err != nil {
		return fmt.Errorf("waiting for the client's STARTTLS request: %w", err)
	}
	if strings.HasSuffix(request, "</stream:stream>") {
		a.client("closed the stream")
		return errClientQuit
	}
	// Read to the end of the <starttls .../> element.
	if _, err := readUntil(reader, ">"); err != nil {
		return err
	}
	a.client("<starttls/>")
	if _, err := io.WriteString(conn, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); err != nil {
		return err
	}
	a.server("<proceed/>")
	return nil
}

// xmlAttribute finds name='value' or name="value" in an XML start tag and
// returns the value. This is enough for the stream opening; it is not a
// general XML reader.
func xmlAttribute(tag string, name string) string {
	for _, quote := range []string{"'", "\""} {
		marker := " " + name + "=" + quote
		start := strings.Index(tag, marker)
		if start < 0 {
			continue
		}
		rest := tag[start+len(marker):]
		if end := strings.Index(rest, quote); end >= 0 {
			return rest[:end]
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Helpers for the text protocols
// ---------------------------------------------------------------------------

// say sends lines to the client, each ended with CR LF, and records them.
func say(conn net.Conn, a *Accepted, lines ...string) error {
	for _, line := range lines {
		a.server(line)
	}
	_, err := io.WriteString(conn, strings.Join(lines, "\r\n")+"\r\n")
	return err
}

// hear reads one line from the client and records it. Passwords are never
// recorded: clavesight refuses logins, but a client might still send one.
func hear(reader *bufio.Reader, a *Accepted) (string, error) {
	line, err := readLine(reader)
	if err != nil {
		return "", fmt.Errorf("waiting for the client's next command: %w", err)
	}
	a.client(hidePassword(line))
	return line, nil
}

// hidePassword replaces anything after a login command with "(hidden)",
// so passwords never reach the report.
func hidePassword(line string) string {
	words := strings.Fields(line)
	for i, word := range words {
		switch strings.ToUpper(word) {
		case "PASS", "LOGIN", "AUTH", "AUTHENTICATE", "APOP", "AUTHINFO":
			// "AUTH TLS" (FTP) is the request for TLS, not a login. Only
			// that: "a1 LOGIN tls secret" is a user named "tls".
			if strings.EqualFold(word, "AUTH") && i+2 == len(words) {
				switch strings.ToUpper(words[i+1]) {
				case "TLS", "TLS-C", "SSL":
					return line
				}
			}
			return strings.Join(words[:i+1], " ") + " (hidden)"
		}
	}
	return line
}

// firstWord returns the first word of a line.
func firstWord(line string) string {
	if fields := strings.Fields(line); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// quoteOrNone quotes a value, or says "(none)" if it is empty.
func quoteOrNone(value string) string {
	if value == "" {
		return "(none)"
	}
	return fmt.Sprintf("%q", value)
}
