package starttls

// MySQL and MariaDB (they share one protocol). See "Protocol::Handshake"
// and "Protocol::SSLRequest" in the MySQL client/server protocol
// documentation, or the MariaDB "Connection" protocol page.
//
// The server speaks first:
//
//	server: greeting ("initial handshake packet"): protocol version 10,
//	        the server version such as "11.4.14-MariaDB", and capability
//	        flags, one of which (CLIENT_SSL) says TLS is available
//	client: SSLRequest: a fixed 32-byte packet with CLIENT_SSL set
//	        ... from here on, an ordinary TLS handshake ...
//
// The server does not answer the SSLRequest; it waits for the ClientHello.
//
// Every message is a "packet": 3 bytes of length (least significant byte
// first), 1 byte of sequence number, then the content.
//
// WARNING: MySQL and MariaDB count failed connections from each client
// address and, after max_connect_errors of them in a row, block that
// address (error 1129) until an administrator runs FLUSH HOSTS. A TLS scan
// makes many connections that stop part-way through, so see docs/SERVERS.md.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// mysqlClientSSL is the capability flag meaning "TLS".
const mysqlClientSSL = 0x0800

// mysqlSSLRequest is the complete SSLRequest packet.
var mysqlSSLRequest = []byte{
	0x20, 0x00, 0x00, // length of the content: 32 bytes
	0x01, // sequence number: 1 (the greeting was 0)

	// Capability flags: CLIENT_PROTOCOL_41 (0x0200), CLIENT_SSL (0x0800)
	// and CLIENT_SECURE_CONNECTION (0x8000).
	0x00, 0x8a, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x01, // largest packet we accept: 16 MiB
	0x21, // character set 33: utf8_general_ci
	// 23 reserved bytes, all zero.
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
}

// Error codes the server may send instead of a greeting.
const (
	mysqlTooManyConnections = 1040 // ER_CON_COUNT_ERROR
	mysqlHostBlocked        = 1129 // ER_HOST_IS_BLOCKED
	mysqlHostNotAllowed     = 1130 // ER_HOST_NOT_PRIVILEGED
)

// ErrHostBlocked means a server has blocked our address after too many failed
// connections. The text is MySQL's and MariaDB's; IRC has one of its own (ircBlocked).
var ErrHostBlocked = errors.New("the server has blocked this computer's address after too many failed connections " +
	"(MySQL/MariaDB error 1129); an administrator must run FLUSH HOSTS (or \"mariadb-admin flush-hosts\") to unblock it. " +
	"Raise max_connect_errors on the server before scanning again")

// negotiateMySQL reads the greeting, checks the server offers TLS, and
// sends the SSLRequest.
func negotiateMySQL(conn net.Conn, reader *bufio.Reader) error {
	greeting, err := readMySQLPacket(reader)
	if err != nil {
		return fmt.Errorf("reading greeting: %w", err)
	}
	if err := mysqlErrorPacket(greeting); err != nil {
		return err
	}

	offersTLS, err := mysqlOffersTLS(greeting)
	if err != nil {
		return err
	}
	if !offersTLS {
		return errors.New("server does not support TLS")
	}

	_, err = conn.Write(mysqlSSLRequest)
	return err
}

// readMySQLPacket reads one packet and returns its content.
func readMySQLPacket(reader *bufio.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length > 64*1024 { // greetings are about 100 bytes
		return nil, errTooLong
	}
	content := make([]byte, length)
	if _, err := io.ReadFull(reader, content); err != nil {
		return nil, err
	}
	return content, nil
}

// mysqlErrorPacket turns an error packet (first byte 0xFF) into an error,
// or returns nil if the packet is not an error.
func mysqlErrorPacket(content []byte) error {
	if len(content) < 3 || content[0] != 0xff {
		return nil
	}
	code := binary.LittleEndian.Uint16(content[1:3])
	message := string(content[3:])
	switch code {
	case mysqlTooManyConnections:
		return fmt.Errorf("%w: %s", ErrServerBusy, message)
	case mysqlHostBlocked:
		return ErrHostBlocked
	case mysqlHostNotAllowed:
		return fmt.Errorf("the server does not allow connections from this computer (error 1130): %s", message)
	}
	return fmt.Errorf("server sent error %d: %s", code, message)
}

// mysqlOffersTLS reads the greeting and says whether CLIENT_SSL is set.
//
// The greeting is: protocol version (1 byte, 10), server version (text
// ending in a zero byte), connection ID (4 bytes), first part of the
// password challenge (8 bytes), a zero byte, then the lower 2 bytes of the
// capability flags.
func mysqlOffersTLS(greeting []byte) (bool, error) {
	if len(greeting) == 0 || greeting[0] != 10 {
		return false, errors.New("not a MySQL/MariaDB greeting (protocol version is not 10)")
	}
	end := 1
	for end < len(greeting) && greeting[end] != 0 {
		end++
	}
	flagsAt := end + 1 + 4 + 8 + 1
	if flagsAt+2 > len(greeting) {
		return false, errors.New("greeting is too short")
	}
	flags := binary.LittleEndian.Uint16(greeting[flagsAt : flagsAt+2])
	return flags&mysqlClientSSL != 0, nil
}

// LooksLikeMySQL says whether the first bytes a server sent look like a
// MySQL/MariaDB greeting or error packet. It is used to detect the
// protocol, and also returns the server version from a greeting (empty for
// an error packet).
func LooksLikeMySQL(data []byte) (bool, string) {
	// Packet header: length, then sequence number 0.
	if len(data) < 5 || data[3] != 0 {
		return false, ""
	}
	length := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
	if length < 1 || length > 1024 {
		return false, ""
	}
	switch data[4] {
	case 0xff: // an error packet, such as "too many connections"
		return true, ""
	case 10: // protocol version 10, then the version text and a zero byte
		for i := 5; i < len(data) && i < 5+length; i++ {
			if data[i] == 0 {
				return i > 5, string(data[5:i])
			}
			if data[i] < 0x20 || data[i] > 0x7e {
				return false, "" // version text must be printable
			}
		}
	}
	return false, ""
}
