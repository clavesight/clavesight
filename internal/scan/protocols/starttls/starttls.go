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
// Each protocol is in its own file:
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

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// Protocol names, as used on the command line and in the report.
const (
	SMTP     = "smtp"
	IMAP     = "imap"
	POP3     = "pop3"
	FTP      = "ftp"
	LDAP     = "ldap"
	RDP      = "rdp"
	Postgres = "postgres"
	XMPP     = "xmpp"
	// XMPPServer is XMPP between servers (port 5269), not clients.
	XMPPServer = "xmpp-server"
	NNTP       = "nntp"
	Sieve      = "managesieve"
	IRC        = "irc"
	LMTP       = "lmtp"
	MySQL      = "mysql"                 // also MariaDB
	MSSQL      = netreport.StartTLSMSSQL // Microsoft SQL Server
)

// Protocols lists every protocol Negotiate supports.
var Protocols = []string{SMTP, IMAP, POP3, FTP, LDAP, RDP, Postgres, MySQL, MSSQL, XMPP, XMPPServer, NNTP, Sieve, IRC, LMTP}

// CanAccept says whether Accept can play the server's part of the protocol,
// for listening mode. It cannot for the protocols added only for scanning
// servers: nothing in listening mode has needed them yet.
func CanAccept(protocol string) bool {
	switch protocol {
	case XMPPServer, NNTP, Sieve, IRC, LMTP:
		return false
	}
	return IsSupported(protocol)
}

// IsSupported reports whether Negotiate knows the protocol.
func IsSupported(protocol string) bool {
	for _, known := range Protocols {
		if known == protocol {
			return true
		}
	}
	return false
}

// Negotiate does the pre-TLS conversation for the protocol on a freshly
// opened connection. When it returns without an error, the server is
// waiting for a TLS ClientHello, which must be sent on the connection
// Negotiate returns. That is the same connection, except for SQL Server,
// which needs its TLS handshake wrapped (see mssql.go).
//
// domain is only used by XMPP (both kinds), which must name the domain it is
// connecting to.
func Negotiate(conn net.Conn, protocol string, domain string) (net.Conn, error) {
	// One reader for everything we receive, so we can read whole lines.
	reader := bufio.NewReader(conn)

	var err error
	switch protocol {
	case SMTP:
		err = negotiateSMTP(conn, reader)
	case IMAP:
		err = negotiateIMAP(conn, reader)
	case POP3:
		err = negotiatePOP3(conn, reader)
	case FTP:
		err = negotiateFTP(conn, reader)
	case LDAP:
		err = negotiateLDAP(conn, reader)
	case RDP:
		err = negotiateRDP(conn, reader)
	case Postgres:
		err = negotiatePostgres(conn, reader)
	case MySQL:
		err = negotiateMySQL(conn, reader)
	case MSSQL:
		err = negotiateMSSQL(conn, reader)
	case XMPP:
		err = negotiateXMPP(conn, reader, domain, false)
	case XMPPServer:
		err = negotiateXMPP(conn, reader, domain, true)
	case NNTP:
		err = negotiateNNTP(conn, reader)
	case Sieve:
		err = negotiateSieve(conn, reader)
	case IRC:
		err = negotiateIRC(conn, reader)
	case LMTP:
		err = negotiateLMTP(conn, reader)
	default:
		return nil, fmt.Errorf("STARTTLS is not supported for protocol %q", protocol)
	}
	if err != nil {
		return nil, fmt.Errorf("%s STARTTLS: %w", protocol, err)
	}

	// The server should now be silent, waiting for our TLS handshake. If
	// it already sent more, those bytes are stuck in our reader and the
	// TLS handshake would go wrong, so stop here.
	if reader.Buffered() > 0 {
		return nil, fmt.Errorf("%s STARTTLS: server sent unexpected data after agreeing to start TLS", protocol)
	}

	// SQL Server carries the TLS handshake inside its own packets.
	if protocol == MSSQL {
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
