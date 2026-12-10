package starttls

// PostgreSQL (see "SSL Session Encryption" in the PostgreSQL protocol
// documentation).
//
// The client sends a fixed 8-byte "SSLRequest". The server answers with one
// byte: "S" means "yes, start TLS", "N" means "no TLS here".
//
// PostgreSQL 17 and later can also be set up to start with TLS straight
// away; for those servers, scan with plain TLS instead.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
)

// postgresSSLRequest is the complete request: its length (8), then the
// special number 80877103 that means "SSLRequest".
var postgresSSLRequest = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

// negotiatePostgres sends the SSLRequest and checks the one-byte answer.
func negotiatePostgres(conn net.Conn, reader *bufio.Reader) error {
	if _, err := conn.Write(postgresSSLRequest); err != nil {
		return err
	}
	answer, err := reader.ReadByte()
	if err != nil {
		return fmt.Errorf("reading answer: %w", err)
	}
	switch answer {
	case 'S':
		return nil
	case 'N':
		return errors.New("server does not support TLS")
	}
	return fmt.Errorf("server sent an unexpected answer (byte %d)", answer)
}
