package starttls

// Microsoft SQL Server, whose protocol is called TDS (Tabular Data Stream).
// See Microsoft's [MS-TDS] specification, sections 2.2.6.5 (PRELOGIN) and
// 3.2.5.2 (the TLS handshake inside TDS).
//
// SQL Server is unusual: it does not simply switch to TLS. The client sends
// a "pre-login" message saying it wants encryption, the server answers with
// its own encryption setting, and then the TLS handshake is carried INSIDE
// TDS packets: every piece of the handshake, in both directions, gets an
// 8-byte TDS header in front. Only after the handshake does TLS travel on
// its own. The scan never gets that far, so every probe happens in the
// wrapped part.
//
// So, unlike the other protocols, Negotiate hands back a different
// connection for SQL Server: a tdsConn, which adds the TDS header to
// everything sent and removes it from everything received. The TLS scanner
// uses it exactly like an ordinary connection.
//
// This is TDS 7.x, which every SQL Server version uses by default. SQL
// Server 2022 can also be set to "strict" encryption (TDS 8.0), which
// starts with TLS straight away; scan those with --protocol tls.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// TDS packet types we use.
const (
	tdsPreLogin = 0x12 // pre-login messages, and the wrapped TLS handshake
)

// tdsEndOfMessage is the header "status" bit marking a message's last packet.
const tdsEndOfMessage = 0x01

// tdsHeaderSize is the size of a TDS packet header: type (1 byte), status
// (1), length including the header (2, most significant byte first),
// process ID (2), packet number (1) and window (1).
const tdsHeaderSize = 8

// tdsMaxPacket is the largest packet we send: SQL Server's default packet
// size is 4096 bytes.
const tdsMaxPacket = 4096

// Encryption settings in a pre-login message.
const (
	tdsEncryptOff          = 0x00 // TLS for the login only
	tdsEncryptOn           = 0x01 // TLS throughout
	tdsEncryptNotSupported = 0x02 // no TLS at all
	tdsEncryptRequired     = 0x03 // TLS throughout, insisted on
)

// tdsPreLoginRequest is the complete pre-login message we send. It is a
// table of options (type, where its value starts, its length), ended by
// 0xFF, followed by the values. These five options are the ones Microsoft's
// own client sends.
var tdsPreLoginRequest = []byte{
	// TDS header: pre-login, last packet, length 47, process 0, packet 1.
	tdsPreLogin, tdsEndOfMessage, 0x00, 0x2f, 0x00, 0x00, 0x01, 0x00,

	// Option table: type, offset (2 bytes), length (2 bytes).
	0x00, 0x00, 0x1a, 0x00, 0x06, // VERSION: 6 bytes at offset 26
	0x01, 0x00, 0x20, 0x00, 0x01, // ENCRYPTION: 1 byte at offset 32
	0x02, 0x00, 0x21, 0x00, 0x01, // INSTOPT (instance name): 1 byte at 33
	0x03, 0x00, 0x22, 0x00, 0x04, // THREADID: 4 bytes at 34
	0x04, 0x00, 0x26, 0x00, 0x01, // MARS: 1 byte at 38
	0xff, // end of the table

	// The values.
	0x10, 0x00, 0x00, 0x00, 0x00, 0x00, // our version: 16.0 (unimportant)
	tdsEncryptOn,           // we want TLS
	0x00,                   // instance name: empty (the default instance)
	0x00, 0x00, 0x00, 0x00, // thread ID: 0
	0x00, // MARS (multiple result sets): off
}

// negotiateMSSQL sends the pre-login message and checks the server's
// encryption answer. The caller then wraps the connection in a tdsConn.
func negotiateMSSQL(conn net.Conn, reader *bufio.Reader) error {
	if _, err := conn.Write(tdsPreLoginRequest); err != nil {
		return err
	}
	reply, err := readTDSMessage(reader)
	if err != nil {
		return fmt.Errorf("reading pre-login answer: %w", err)
	}

	encryption, found := tdsOption(reply, 0x01)
	if !found || len(encryption) != 1 {
		return errors.New("the server's pre-login answer has no encryption setting (is this SQL Server?)")
	}
	switch encryption[0] {
	case tdsEncryptOff, tdsEncryptOn, tdsEncryptRequired:
		return nil // TLS follows
	case tdsEncryptNotSupported:
		return errors.New("server does not support TLS (it has encryption turned off and no certificate)")
	}
	return fmt.Errorf("server sent an unknown encryption setting (%d)", encryption[0])
}

// readTDSMessage reads TDS packets up to the end of a message and returns
// their contents joined together.
func readTDSMessage(reader io.Reader) ([]byte, error) {
	message := []byte{}
	for {
		status, content, err := readTDSPacket(reader)
		if err != nil {
			return nil, err
		}
		message = append(message, content...)
		if len(message) > 64*1024 {
			return nil, errTooLong
		}
		if status&tdsEndOfMessage != 0 {
			return message, nil
		}
	}
}

// readTDSPacket reads one TDS packet and returns its status and contents.
func readTDSPacket(reader io.Reader) (byte, []byte, error) {
	header := make([]byte, tdsHeaderSize)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(header[2:4]))
	if length < tdsHeaderSize {
		return 0, nil, fmt.Errorf("TDS packet has an impossible length (%d)", length)
	}
	content := make([]byte, length-tdsHeaderSize)
	if _, err := io.ReadFull(reader, content); err != nil {
		return 0, nil, err
	}
	return header[1], content, nil
}

// tdsOption finds an option's value in a pre-login message.
func tdsOption(message []byte, optionType byte) ([]byte, bool) {
	for i := 0; i+5 <= len(message) && message[i] != 0xff; i += 5 {
		if message[i] != optionType {
			continue
		}
		offset := int(binary.BigEndian.Uint16(message[i+1 : i+3]))
		length := int(binary.BigEndian.Uint16(message[i+3 : i+5]))
		if offset+length > len(message) {
			return nil, false
		}
		return message[offset : offset+length], true
	}
	return nil, false
}

// tdsConn carries a TLS handshake inside TDS pre-login packets. It behaves
// like the connection it wraps, except that Write adds TDS headers and Read
// removes them.
type tdsConn struct {
	net.Conn // the real connection: Close, deadlines and so on pass straight through

	reader       io.Reader // where packets are read from: normally Conn itself
	unread       []byte    // received TLS bytes not yet handed to Read
	packetNumber byte      // counts the packets we send, as TDS expects
}

// newTDSConn wraps a connection whose pre-login is done.
func newTDSConn(conn net.Conn) *tdsConn {
	return &tdsConn{Conn: conn, reader: conn, packetNumber: 1}
}

// newTDSConnWithReader is newTDSConn for listening mode, where received
// bytes must come through the buffered reader that already holds the
// start of the client's messages.
func newTDSConnWithReader(conn net.Conn, reader io.Reader) *tdsConn {
	return &tdsConn{Conn: conn, reader: reader, packetNumber: 1}
}

// Write sends data as one TDS message, split into packets if it is large.
func (c *tdsConn) Write(data []byte) (int, error) {
	remaining := data
	for {
		size := len(remaining)
		if size > tdsMaxPacket-tdsHeaderSize {
			size = tdsMaxPacket - tdsHeaderSize
		}
		status := byte(0)
		if size == len(remaining) {
			status = tdsEndOfMessage // the last packet of this message
		}

		packet := make([]byte, tdsHeaderSize, tdsHeaderSize+size)
		packet[0] = tdsPreLogin
		packet[1] = status
		binary.BigEndian.PutUint16(packet[2:4], uint16(tdsHeaderSize+size))
		packet[6] = c.packetNumber
		packet = append(packet, remaining[:size]...)
		c.packetNumber++ // wraps round from 255 to 0, as TDS allows

		if _, err := c.Conn.Write(packet); err != nil {
			return 0, err
		}
		remaining = remaining[size:]
		if len(remaining) == 0 {
			return len(data), nil
		}
	}
}

// Read hands back received TLS bytes, reading the next TDS packet and
// removing its header when it has none left.
func (c *tdsConn) Read(buffer []byte) (int, error) {
	for len(c.unread) == 0 {
		_, content, err := readTDSPacket(c.reader)
		if err != nil {
			return 0, err
		}
		c.unread = content
	}
	n := copy(buffer, c.unread)
	c.unread = c.unread[n:]
	return n, nil
}
