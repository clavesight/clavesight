package starttls

// LDAP StartTLS (RFC 4511 section 4.14).
//
// LDAP is a binary protocol. Its messages are encoded with "BER", where
// every item is written as: a tag byte (what kind of item), a length, then
// the contents. Items can contain other items.
//
// To start TLS we send one fixed "extended request" naming the StartTLS
// operation, and read the answer. A result code of 0 means "go ahead".
//
// On Windows domain controllers, StartTLS only works if the controller has
// a suitable certificate installed; otherwise the answer is an error code.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
)

// ldapStartTLSRequest is the complete StartTLS request. Broken down:
//
//	30 1d                    a SEQUENCE (an LDAP message), 29 bytes long
//	   02 01 01              message number 1
//	   77 18                 an extended request, 24 bytes long
//	      80 16 "1.3.6.1..." the StartTLS operation's name (22 bytes)
var ldapStartTLSRequest = append(
	[]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16},
	[]byte("1.3.6.1.4.1.1466.20037")...,
)

// BER tags we look for in the answer.
const (
	berSequence          = 0x30
	berInteger           = 0x02
	berEnumerated        = 0x0a
	ldapExtendedResponse = 0x78
)

// ldapResultNames gives names to the LDAP result codes a StartTLS request
// is most likely to get back.
var ldapResultNames = map[int]string{
	1:  "operationsError",
	2:  "protocolError (often: the server does not support StartTLS)",
	52: "unavailable (often: no certificate installed on the server)",
	53: "unwillingToPerform",
}

// negotiateLDAP sends the StartTLS request and checks the answer.
func negotiateLDAP(conn net.Conn, reader *bufio.Reader) error {
	if _, err := conn.Write(ldapStartTLSRequest); err != nil {
		return err
	}

	// The answer is one LDAP message: a SEQUENCE.
	tag, message, err := readBERItem(reader)
	if err != nil {
		return fmt.Errorf("reading answer: %w", err)
	}
	if tag != berSequence {
		return errors.New("server did not answer with an LDAP message")
	}

	// Inside: the message number, then the extended response.
	tag, _, rest, err := splitBERItem(message)
	if err != nil || tag != berInteger {
		return errors.New("server's LDAP answer has no message number")
	}
	tag, response, _, err := splitBERItem(rest)
	if err != nil || tag != ldapExtendedResponse {
		return errors.New("server's LDAP answer is not an extended response")
	}

	// The extended response starts with the result code.
	tag, code, _, err := splitBERItem(response)
	if err != nil || tag != berEnumerated || len(code) != 1 {
		return errors.New("server's LDAP answer has no result code")
	}
	if code[0] != 0 {
		name := ldapResultNames[int(code[0])]
		if name == "" {
			name = "see RFC 4511 for the meaning"
		}
		return fmt.Errorf("server refused StartTLS with result code %d: %s", code[0], name)
	}
	return nil
}

// readBERItem reads one complete BER item from the connection and returns
// its tag and contents.
func readBERItem(reader *bufio.Reader) (byte, []byte, error) {
	tag, err := reader.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	length, err := readBERLength(reader)
	if err != nil {
		return 0, nil, err
	}
	if length > 65536 {
		return 0, nil, errTooLong
	}
	contents := make([]byte, length)
	if _, err := io.ReadFull(reader, contents); err != nil {
		return 0, nil, err
	}
	return tag, contents, nil
}

// splitBERItem takes the first BER item off the front of data. It returns
// the item's tag and contents, and whatever follows the item.
func splitBERItem(data []byte) (byte, []byte, []byte, error) {
	reader := bufio.NewReader(bytes.NewReader(data))
	tag, contents, err := readBERItem(reader)
	if err != nil {
		return 0, nil, nil, err
	}
	rest, _ := io.ReadAll(reader)
	return tag, contents, rest, nil
}

// readBERLength reads a BER length. Lengths under 128 are one byte. Longer
// ones start with a byte 0x80+n, followed by the length in n bytes. Windows
// (Active Directory) uses four bytes even for short lengths.
func readBERLength(reader *bufio.Reader) (int, error) {
	first, err := reader.ReadByte()
	if err != nil {
		return 0, err
	}
	if first < 0x80 {
		return int(first), nil
	}

	count := int(first & 0x7f)
	if count == 0 || count > 4 {
		return 0, errors.New("unsupported BER length")
	}
	length := 0
	for i := 0; i < count; i++ {
		b, err := reader.ReadByte()
		if err != nil {
			return 0, err
		}
		length = length<<8 | int(b)
		// Stop here, before a huge number can overflow on 32-bit machines.
		if length > 65536 {
			return 0, errTooLong
		}
	}
	return length, nil
}
