// Package starttls does the plain-text conversation some services need
// before TLS can start.
//
// Many services do not begin with TLS. They begin in plain text (or their
// own binary format) and switch to TLS when the client asks. For example,
// with SMTP:
//
//	server: 220 mail.example.com ESMTP
//	client: EHLO clavesight
//	server: 250-mail.example.com
//	server: 250 STARTTLS
//	client: STARTTLS
//	server: 220 Ready to start TLS
//	        ... from here on, an ordinary TLS handshake ...
//
// Negotiate does the part before the TLS handshake, for each protocol we
// support. The TLS scanner calls it on every new connection, then carries
// on exactly as it would with a plain TLS server.
//
// Accept (server.go) is the other way round, for listening mode: it plays
// the server's part, so a client gets as far as its TLS ClientHello.
//
// protocols.go has the table of the protocols: their names, ports, greetings
// and which functions do their conversation. Each conversation is in its own
// file:
//
//	text.go      SMTP, IMAP, POP3 and FTP (simple text lines)
//	ldap.go      LDAP
//	rdp.go       Remote Desktop (RDP)
//	postgres.go  PostgreSQL
//	mysql.go     MySQL and MariaDB
//	mssql.go     Microsoft SQL Server (TLS inside its own packets)
//	xmpp.go      XMPP (Jabber), client and server connections
//	nntp.go      NNTP (news)
//	sieve.go     ManageSieve
//	irc.go       IRC
//
// (LMTP is in text.go, with SMTP.)
package starttls

import (
	"bufio"
	"errors"
	"fmt"
	"net"
)

// Negotiate does the pre-TLS conversation for the protocol on a freshly
// opened connection. When it returns without an error, the server is
// waiting for a TLS ClientHello, which must be sent on the connection
// Negotiate returns. That is the same connection, except for SQL Server,
// which needs its TLS handshake wrapped (see mssql.go).
//
// domain is only used by XMPP (both kinds), which must name the domain it is
// connecting to.
func Negotiate(conn net.Conn, protocol string, domain string) (net.Conn, error) {
	p, found := Named(protocol)
	if !found {
		return nil, fmt.Errorf("STARTTLS is not supported for protocol %q", protocol)
	}
	// One reader for everything we receive, so we can read whole lines.
	reader := bufio.NewReader(conn)
	if err := p.negotiate(conn, reader, domain); err != nil {
		return nil, fmt.Errorf("%s STARTTLS: %w", protocol, err)
	}

	// The server should now be silent, waiting for our TLS handshake. If
	// it already sent more, those bytes are stuck in our reader and the
	// TLS handshake would go wrong, so stop here.
	if reader.Buffered() > 0 {
		return nil, fmt.Errorf("%s STARTTLS: server sent unexpected data after agreeing to start TLS", protocol)
	}

	// SQL Server carries the TLS handshake inside its own packets.
	if p.insidePackets {
		return newTDSConn(conn), nil
	}
	return conn, nil
}

// ErrServerBusy means the server said "too busy, try again later" (for
// example SMTP's "421 Too many concurrent connections"). Mail servers often
// limit how many connections one client may have at once, and a scan makes
// many connections, so this is worth waiting and retrying for.
var ErrServerBusy = errors.New("server is busy (asked us to try again later)")

// errTooLong stops us reading for ever from a server that never finishes
// its reply.
var errTooLong = errors.New("server reply is too long")
