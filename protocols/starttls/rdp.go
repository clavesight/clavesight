package starttls

// Remote Desktop (RDP), as described in Microsoft's [MS-RDPBCGR] document,
// section 1.3.1.1.
//
// An RDP client starts with a short binary "connection request" that says
// which security methods it supports. We say "TLS, or TLS with network level
// authentication (CredSSP)". Both start with an ordinary TLS handshake. The
// server answers with the method it picked, or a failure code.
//
// Very old servers, or ones set to "RDP security layer" only, do not use TLS
// at all; we report that as an error, since there is nothing to scan.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// rdpConnectionRequest is the complete request (19 bytes). Broken down:
//
//	03 00 00 13            TPKT header: version 3, total length 19
//	0e e0 00 00 00 00 00   X.224 Connection Request
//	01 00 08 00            RDP negotiation request, 8 bytes long
//	03 00 00 00            we support: TLS (1) + CredSSP (2) = 3
var rdpConnectionRequest = []byte{
	0x03, 0x00, 0x00, 0x13,
	0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x08, 0x00,
	0x03, 0x00, 0x00, 0x00,
}

// Types of RDP negotiation answer.
const (
	rdpNegotiationResponse = 0x02
	rdpNegotiationFailure  = 0x03
)

// rdpSecurityNames names the security methods a server can pick.
var rdpSecurityNames = map[uint32]string{
	0: "standard RDP security (no TLS)",
	1: "TLS",
	2: "CredSSP (TLS with network level authentication)",
	8: "CredSSP with early user authorisation",
}

// rdpFailureNames explains the failure codes a server can send.
var rdpFailureNames = map[uint32]string{
	1: "server requires TLS",
	2: "server does not allow TLS (standard RDP security only)",
	3: "server has no certificate for TLS",
	4: "inconsistent request",
	5: "server requires CredSSP",
	6: "server requires TLS with user authentication",
}

// negotiateRDP sends the connection request and checks the answer.
func negotiateRDP(conn net.Conn, reader *bufio.Reader) error {
	if _, err := conn.Write(rdpConnectionRequest); err != nil {
		return err
	}

	// The answer starts with a TPKT header: version 3, then the total
	// length in 2 bytes.
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return fmt.Errorf("reading answer: %w", err)
	}
	if header[0] != 3 {
		return errors.New("server did not answer with an RDP message")
	}
	length := int(binary.BigEndian.Uint16(header[2:4]))
	if length < 4 || length > 1024 {
		return errors.New("server's RDP answer has an invalid length")
	}
	answer := make([]byte, length-4)
	if _, err := io.ReadFull(reader, answer); err != nil {
		return fmt.Errorf("reading answer: %w", err)
	}

	// The answer is a 7-byte X.224 header followed by the 8-byte
	// negotiation answer. Without that part, the server is too old to
	// support TLS.
	if len(answer) < 15 {
		return errors.New("server does not support TLS (no security negotiation in its answer)")
	}
	answerType := answer[7]
	value := binary.LittleEndian.Uint32(answer[11:15])

	switch answerType {
	case rdpNegotiationResponse:
		if value == 0 {
			return errors.New("server picked standard RDP security, which does not use TLS")
		}
		if _, known := rdpSecurityNames[value]; !known {
			return fmt.Errorf("server picked unknown security method %d", value)
		}
		return nil
	case rdpNegotiationFailure:
		reason := rdpFailureNames[value]
		if reason == "" {
			reason = fmt.Sprintf("failure code %d", value)
		}
		return fmt.Errorf("server refused: %s", reason)
	}
	return fmt.Errorf("server sent an unknown RDP negotiation answer (type %d)", answerType)
}
