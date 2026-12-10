package starttls

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
)

// tdsPreLoginReply builds the pre-login answer a SQL Server sends, with the
// given encryption setting. (The real SQL Server 2022 answer has the same
// options; its version is 16.0.4315.)
func tdsPreLoginReply(encryption byte) []byte {
	content := []byte{
		0x00, 0x00, 0x1a, 0x00, 0x06, // VERSION
		0x01, 0x00, 0x20, 0x00, 0x01, // ENCRYPTION
		0x02, 0x00, 0x21, 0x00, 0x01, // INSTOPT
		0x03, 0x00, 0x22, 0x00, 0x00, // THREADID (empty in replies)
		0x04, 0x00, 0x22, 0x00, 0x01, // MARS
		0xff,
		0x10, 0x00, 0x10, 0xdb, 0x00, 0x00, // version 16.0.4315
		encryption,
		0x00, // instance: OK
		0x00, // MARS off
	}
	// Packet type 4 ("tabular result") is what servers use for replies.
	header := []byte{0x04, tdsEndOfMessage, 0x00, byte(tdsHeaderSize + len(content)), 0x00, 0x00, 0x01, 0x00}
	return append(header, content...)
}

// mssqlServerScript plays a SQL Server that offers TLS. It is used by
// TestNegotiateSuccess.
//
// SQL Server's TLS handshake is wrapped in TDS packets, so this script
// does the handshake itself, through a tdsConn, and returns false so that
// startServer does not also try an ordinary one.
func mssqlServerScript(conn net.Conn, reader *bufio.Reader) bool {
	request := make([]byte, len(tdsPreLoginRequest))
	if _, err := io.ReadFull(conn, request); err != nil || !bytes.Equal(request, tdsPreLoginRequest) {
		return false
	}
	conn.Write(tdsPreLoginReply(tdsEncryptOn))
	config := &tls.Config{Certificates: []tls.Certificate{testCertificateForScripts}}
	tls.Server(newTDSConn(conn), config).Handshake()
	return false
}

// testCertificateForScripts is the certificate for scripts that do their own
// TLS handshake. TestNegotiateSuccess sets it, because scripts have no
// *testing.T to make one with.
var testCertificateForScripts tls.Certificate

func TestMSSQLRefusals(t *testing.T) {
	tests := []struct {
		name      string
		reply     []byte
		wantError string
	}{
		{"encryption not supported", tdsPreLoginReply(tdsEncryptNotSupported), "does not support TLS"},
		{"no encryption option", []byte{0x04, 0x01, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0xff}, "no encryption setting"},
	}
	for _, test := range tests {
		reply := test.reply
		address := startServer(t, func(conn net.Conn, reader *bufio.Reader) bool {
			io.ReadFull(conn, make([]byte, len(tdsPreLoginRequest)))
			conn.Write(reply)
			return false
		})
		err := negotiateAndHandshake(address, MSSQL, "")
		if err == nil || !strings.Contains(err.Error(), test.wantError) {
			t.Errorf("%s: got error %v, want one containing %q", test.name, err, test.wantError)
		}
	}
}

// TestTDSConnSplitsAndJoins checks that a large write goes out as several
// TDS packets, only the last marked "end of message", and that reading
// puts the pieces back together without the headers.
func TestTDSConnSplitsAndJoins(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	data := bytes.Repeat([]byte("0123456789"), 1000) // 10,000 bytes: 3 packets
	go func() {
		newTDSConn(client).Write(data)
	}()

	// Look at the raw packets.
	received := []byte{}
	statuses := []byte{}
	for len(received) < len(data) {
		status, content, err := readTDSPacket(server)
		if err != nil {
			t.Fatal(err)
		}
		if len(content)+tdsHeaderSize > tdsMaxPacket {
			t.Errorf("packet of %d bytes is larger than %d", len(content)+tdsHeaderSize, tdsMaxPacket)
		}
		statuses = append(statuses, status)
		received = append(received, content...)
	}
	if !bytes.Equal(received, data) || !bytes.Equal(statuses, []byte{0, 0, tdsEndOfMessage}) {
		t.Errorf("got %d bytes in packets with statuses %v", len(received), statuses)
	}

	// And reading through a tdsConn removes the headers again.
	go func() {
		newTDSConn(server).Write(data)
	}()
	joined := make([]byte, len(data))
	if _, err := io.ReadFull(newTDSConn(client), joined); err != nil || !bytes.Equal(joined, data) {
		t.Errorf("reading back through tdsConn failed: %v", err)
	}
}
