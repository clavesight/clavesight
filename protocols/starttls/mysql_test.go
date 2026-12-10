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

// mysqlGreetingPacket builds a greeting like the one MariaDB 11.4 sends,
// with the given lower capability flags (0xfffe in the real one, which
// includes CLIENT_SSL).
func mysqlGreetingPacket(flags uint16) []byte {
	content := []byte{10}                                   // protocol version
	content = append(content, "11.4.14-MariaDB-ubu2404"...) // server version
	content = append(content, 0)
	content = append(content, 5, 0, 0, 0)    // connection ID
	content = append(content, "abcdefgh"...) // first part of the password challenge
	content = append(content, 0)             // filler
	content = binary.LittleEndian.AppendUint16(content, flags)
	content = append(content, 0x2d, 0x02, 0x00)    // character set, status
	content = append(content, 0xff, 0x81, 0x15)    // upper flags, challenge length
	content = append(content, make([]byte, 10)...) // reserved
	content = append(content, "ijklmnopqrst\x00mysql_native_password\x00"...)
	return mysqlPacket(0, content)
}

// mysqlErrorPacketBytes builds the error packet a server sends instead of
// a greeting.
func mysqlErrorPacketBytes(code uint16, message string) []byte {
	content := []byte{0xff}
	content = binary.LittleEndian.AppendUint16(content, code)
	return mysqlPacket(0, append(content, message...))
}

// mysqlPacket adds the 4-byte packet header.
func mysqlPacket(sequence byte, content []byte) []byte {
	n := len(content)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), sequence}, content...)
}

// mysqlServerScript plays a MySQL/MariaDB server that offers TLS. It is
// used by TestNegotiateSuccess.
//
// It reads the SSLRequest straight from conn, not through reader: the
// client sends its TLS ClientHello right behind the SSLRequest without
// waiting, and reader would swallow the start of it.
func mysqlServerScript(conn net.Conn, reader *bufio.Reader) bool {
	conn.Write(mysqlGreetingPacket(0xfffe))
	request := make([]byte, len(mysqlSSLRequest))
	if _, err := io.ReadFull(conn, request); err != nil || !bytes.Equal(request, mysqlSSLRequest) {
		return false
	}
	return true // the server says nothing more: TLS starts
}

func TestMySQLRefusals(t *testing.T) {
	tests := []struct {
		name      string
		greeting  []byte
		wantError string
		wantIs    error
	}{
		{"no TLS", mysqlGreetingPacket(0xfffe &^ mysqlClientSSL), "does not support TLS", nil},
		{"blocked", mysqlErrorPacketBytes(1129, "Host '192.0.2.9' is blocked because of many connection errors"), "FLUSH HOSTS", ErrHostBlocked},
		{"too many connections", mysqlErrorPacketBytes(1040, "Too many connections"), "busy", ErrServerBusy},
		{"host not allowed", mysqlErrorPacketBytes(1130, "Host '192.0.2.9' is not allowed to connect"), "error 1130", nil},
		{"not MySQL", mysqlPacket(0, []byte{9, 'x', 0}), "protocol version is not 10", nil},
	}
	for _, test := range tests {
		greeting := test.greeting
		address := startServer(t, func(conn net.Conn, reader *bufio.Reader) bool {
			conn.Write(greeting)
			return false
		})
		err := negotiateAndHandshake(address, MySQL, "")
		if err == nil || !strings.Contains(err.Error(), test.wantError) {
			t.Errorf("%s: got error %v, want one containing %q", test.name, err, test.wantError)
		}
		if test.wantIs != nil && !errors.Is(err, test.wantIs) {
			t.Errorf("%s: error %v should match %v", test.name, err, test.wantIs)
		}
	}
}

func TestLooksLikeMySQL(t *testing.T) {
	found, version := LooksLikeMySQL(mysqlGreetingPacket(0xfffe))
	if !found || version != "11.4.14-MariaDB-ubu2404" {
		t.Errorf("greeting: got %v %q", found, version)
	}
	if found, _ := LooksLikeMySQL(mysqlErrorPacketBytes(1129, "blocked")); !found {
		t.Error("error packet not recognised")
	}
	for _, other := range []string{"", "SSH-2.0-x\r\n", "220 mail ESMTP\r\n", "HELLO THERE\r\n", "\x05\x00\x00\x00\x0a\x01\x02"} {
		if found, _ := LooksLikeMySQL([]byte(other)); found {
			t.Errorf("%q wrongly recognised as MySQL", other)
		}
	}
}
