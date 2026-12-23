package starttls

// The server side of STARTTLS for the binary protocols, for listening mode.
// See server.go for the overview. Each function reads the client's request
// to start TLS and answers "yes"; the formats are explained in the client
// side's files (ldap.go, rdp.go, postgres.go, mysql.go and mssql.go).

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// ---------------------------------------------------------------------------
// LDAP (RFC 4511 section 4.14)
// ---------------------------------------------------------------------------

// ldapStartTLSName is the name of the StartTLS operation.
const ldapStartTLSName = "1.3.6.1.4.1.1466.20037"

// ldapOperationNames names the LDAP requests a client might send instead of
// StartTLS, for the error message.
var ldapOperationNames = map[byte]string{
	0x60: "bind (login) request",
	0x42: "unbind request",
	0x63: "search request",
	0x77: "extended request",
}

// acceptLDAP reads the client's first LDAP message, which must be a
// StartTLS request, and answers "success".
func acceptLDAP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	tag, message, err := readBERItem(reader)
	if err != nil {
		return fmt.Errorf("reading the client's request: %w", err)
	}
	if tag != berSequence {
		return errors.New("the client did not send an LDAP message")
	}

	// Inside: the message number (echoed in the answer), then the request.
	tag, messageID, rest, err := splitBERItem(message)
	if err != nil || tag != berInteger {
		return errors.New("the client's LDAP message has no message number")
	}
	operation, request, _, err := splitBERItem(rest)
	if err != nil {
		return errors.New("the client's LDAP message has no request")
	}
	name := ""
	if operation == 0x77 { // an extended request: its name comes first
		if nameTag, value, _, err := splitBERItem(request); err == nil && nameTag == 0x80 {
			name = string(value)
		}
	}
	if name != ldapStartTLSName {
		description := ldapOperationNames[operation]
		if description == "" {
			description = fmt.Sprintf("request (tag 0x%02x)", operation)
		}
		a.client("LDAP " + description)
		return fmt.Errorf("the client sent an LDAP %s instead of StartTLS", description)
	}
	a.client("LDAP StartTLS request")

	// The answer: an extended response with result code 0 (success), an
	// empty matched name and message, and the StartTLS name.
	response := []byte{berEnumerated, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	response = append(response, berItem(0x8a, []byte(ldapStartTLSName))...)
	answer := berItem(berSequence, append(berItem(berInteger, messageID), berItem(ldapExtendedResponse, response)...))
	if _, err := conn.Write(answer); err != nil {
		return err
	}
	a.server("LDAP StartTLS response: success")
	return nil
}

// berItem writes one BER item with a short (one-byte) length. The items
// written here are all under 128 bytes.
func berItem(tag byte, contents []byte) []byte {
	return append([]byte{tag, byte(len(contents))}, contents...)
}

// ---------------------------------------------------------------------------
// RDP ([MS-RDPBCGR] section 1.3.1.1)
// ---------------------------------------------------------------------------

// RDP security methods a client can offer (they are bit flags).
const (
	rdpTLS     = 0x01
	rdpCredSSP = 0x02
)

// acceptRDP reads the client's connection request and picks a security
// method that starts with TLS: CredSSP (network level authentication) if
// the client offers it, otherwise plain TLS.
func acceptRDP(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return fmt.Errorf("reading the client's request: %w", err)
	}
	length := int(binary.BigEndian.Uint16(header[2:4]))
	if header[0] != 3 || length < 11 || length > 1024 {
		return errors.New("the client did not send an RDP connection request")
	}
	request := make([]byte, length-4)
	if _, err := io.ReadFull(reader, request); err != nil {
		return fmt.Errorf("reading the client's request: %w", err)
	}
	if request[1] != 0xe0 { // X.224 Connection Request
		return errors.New("the client did not send an RDP connection request")
	}

	// After the 7-byte X.224 header there may be a "Cookie: ...\r\n"
	// line (it names the user, so it is not recorded), then the 8-byte
	// negotiation request listing the security methods offered.
	rest := request[7:]
	if bytes.HasPrefix(rest, []byte("Cookie:")) {
		if end := bytes.Index(rest, []byte("\r\n")); end >= 0 {
			rest = rest[end+2:]
		}
	}
	offered := uint32(0)
	if len(rest) >= 8 && rest[0] == 0x01 {
		offered = binary.LittleEndian.Uint32(rest[4:8])
	}
	a.client(fmt.Sprintf("RDP connection request, offering security methods 0x%x", offered))

	chosen := uint32(0)
	switch {
	case offered&rdpCredSSP != 0:
		chosen = rdpCredSSP
	case offered&rdpTLS != 0:
		chosen = rdpTLS
	default:
		// Failure code 1: "the server requires TLS".
		_, _ = conn.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			rdpNegotiationFailure, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00})
		a.server("RDP negotiation failure: TLS required")
		return errors.New("the client offered only standard RDP security, which does not use TLS")
	}

	confirm := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		rdpNegotiationResponse, 0x00, 0x08, 0x00}
	confirm = binary.LittleEndian.AppendUint32(confirm, chosen)
	if _, err := conn.Write(confirm); err != nil {
		return err
	}
	a.server("RDP connection confirm, choosing " + rdpSecurityNames[chosen])
	return nil
}

// ---------------------------------------------------------------------------
// PostgreSQL
// ---------------------------------------------------------------------------

// PostgreSQL request codes (the second 4 bytes of the first message).
const (
	postgresSSLRequestCode    = 80877103
	postgresGSSENCRequestCode = 80877104 // encryption with Kerberos instead of TLS
	postgresProtocol3         = 196608   // an ordinary login (StartupMessage), 3.0; PostgreSQL 18 added 3.2
)

// acceptPostgres reads the client's SSLRequest and answers "S". A client
// that first asks for Kerberos (GSS) encryption is told "N", and then
// normally asks for TLS.
func acceptPostgres(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	for i := 0; i < 3; i++ {
		request := make([]byte, 8)
		if _, err := io.ReadFull(reader, request); err != nil {
			return fmt.Errorf("reading the client's request: %w", err)
		}
		length := binary.BigEndian.Uint32(request[0:4])
		code := binary.BigEndian.Uint32(request[4:8])
		switch {
		case length == 8 && code == postgresSSLRequestCode:
			a.client("PostgreSQL SSLRequest")
			if _, err := conn.Write([]byte("S")); err != nil {
				return err
			}
			a.server("S (go ahead with TLS)")
			return nil
		case length == 8 && code == postgresGSSENCRequestCode:
			a.client("PostgreSQL GSSENCRequest (Kerberos encryption)")
			if _, err := conn.Write([]byte("N")); err != nil {
				return err
			}
			a.server("N (no Kerberos encryption here)")
		case code>>16 == postgresProtocol3>>16:
			a.client("PostgreSQL login (StartupMessage) without asking for TLS")
			return errors.New("the client tried to log in without asking for TLS (sslmode=disable?)")
		default:
			return fmt.Errorf("the client sent an unknown PostgreSQL request (length %d, code %d)", length, code)
		}
	}
	return errNoTLSRequest
}

// ---------------------------------------------------------------------------
// MySQL and MariaDB
// ---------------------------------------------------------------------------

// mysqlServerVersion is the version clavesight's greeting gives. Clients
// look at it, so it is a plausible MySQL version.
const mysqlServerVersion = "8.0.40-clavesight"

// mysqlGreeting builds the greeting ("initial handshake packet") that
// clavesight sends. Its layout is explained in mysql.go. The capability
// flags offer TLS (CLIENT_SSL) along with the usual features of a MySQL 8
// server; the password challenge is a fixed, meaningless value, because no
// login is ever accepted.
func mysqlGreeting() []byte {
	content := []byte{10} // protocol version
	content = append(content, mysqlServerVersion...)
	content = append(content, 0)
	content = append(content, 1, 0, 0, 0)            // connection ID
	content = append(content, "cryptosc"...)         // first part of the challenge
	content = append(content, 0)                     // filler
	content = append(content, 0xff, 0xff)            // capability flags, lower half (includes CLIENT_SSL)
	content = append(content, 0x21)                  // character set 33: utf8_general_ci
	content = append(content, 0x02, 0x00)            // status: autocommit
	content = append(content, 0xff, 0x01)            // capability flags, upper half (includes plugin authentication)
	content = append(content, 21)                    // length of the whole challenge
	content = append(content, make([]byte, 10)...)   // reserved
	content = append(content, "clavesight12\x00"...) // rest of the challenge (12 bytes) and a zero byte
	content = append(content, "mysql_native_password\x00"...)
	n := len(content)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0}, content...)
}

// acceptMySQL sends the greeting and reads the client's SSLRequest. The
// server does not answer an SSLRequest: the client goes straight on to its
// TLS ClientHello.
func acceptMySQL(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	if _, err := conn.Write(mysqlGreeting()); err != nil {
		return err
	}
	a.server("MySQL greeting (version " + mysqlServerVersion + "), offering TLS")

	request, err := readMySQLPacket(reader)
	if err != nil {
		return fmt.Errorf("reading the client's answer: %w", err)
	}
	if len(request) < 4 {
		return errors.New("the client's answer is too short")
	}
	flags := binary.LittleEndian.Uint32(request[0:4])
	if flags&mysqlClientSSL == 0 || len(request) > 32 {
		// A full login (it carries the user name, so it is not recorded).
		a.client("MySQL login without asking for TLS")
		return errors.New("the client tried to log in without asking for TLS (ssl-mode=DISABLED?)")
	}
	a.client(fmt.Sprintf("MySQL SSLRequest (capability flags 0x%08x)", flags))
	return nil
}

// ---------------------------------------------------------------------------
// SQL Server (TDS 7.x)
// ---------------------------------------------------------------------------

// tdsEncryptionNames names the encryption settings in a pre-login message.
var tdsEncryptionNames = map[byte]string{
	tdsEncryptOff:          "off (TLS for the login only)",
	tdsEncryptOn:           "on",
	tdsEncryptNotSupported: "not supported",
	tdsEncryptRequired:     "required",
}

// acceptMSSQL reads the client's pre-login message and answers with
// encryption "on". The TLS handshake then travels inside TDS packets; the
// caller wraps the connection for that.
func acceptMSSQL(conn net.Conn, reader *bufio.Reader, a *Accepted) error {
	request, err := readTDSMessage(reader)
	if err != nil {
		return fmt.Errorf("reading the client's pre-login message: %w", err)
	}
	encryption, found := tdsOption(request, 0x01)
	if !found || len(encryption) != 1 {
		return errors.New("the client's pre-login message has no encryption setting (is this a SQL Server client?)")
	}
	description := tdsEncryptionNames[encryption[0]]
	if description == "" {
		description = fmt.Sprintf("0x%02x", encryption[0])
	}
	text := "SQL Server pre-login, encryption " + description
	if version, found := tdsOption(request, 0x00); found && len(version) >= 4 {
		text += fmt.Sprintf(", client version %d.%d.%d", version[0], version[1], binary.BigEndian.Uint16(version[2:4]))
	}
	a.client(text)
	if encryption[0] == tdsEncryptNotSupported {
		return errors.New("the client does not support encryption")
	}

	if _, err := conn.Write(tdsPreLoginResponse()); err != nil {
		return err
	}
	a.server("SQL Server pre-login answer, encryption on")
	return nil
}

// tdsPreLoginResponse builds clavesight's pre-login answer: the same
// options a real SQL Server sends, with encryption on.
func tdsPreLoginResponse() []byte {
	content := []byte{
		0x00, 0x00, 0x1a, 0x00, 0x06, // VERSION: 6 bytes at offset 26
		0x01, 0x00, 0x20, 0x00, 0x01, // ENCRYPTION: 1 byte at offset 32
		0x02, 0x00, 0x21, 0x00, 0x01, // INSTOPT: 1 byte at offset 33
		0x03, 0x00, 0x22, 0x00, 0x00, // THREADID: empty in answers
		0x04, 0x00, 0x22, 0x00, 0x01, // MARS: 1 byte at offset 34
		0xff,
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, // version 16.0
		tdsEncryptOn,
		0x00, // instance name: accepted
		0x00, // MARS: off
	}
	// Packet type 4 ("tabular result") is what servers answer with.
	header := []byte{0x04, tdsEndOfMessage, 0x00, byte(tdsHeaderSize + len(content)), 0x00, 0x00, 0x01, 0x00}
	return append(header, content...)
}
