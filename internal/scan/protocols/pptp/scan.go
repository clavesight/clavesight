// Package pptp is the PPTP VPN subject (see package subject): it checks for
// a PPTP VPN server (TCP port 1723), and judges, draws and lists in the CBOM
// what it found (subject.go).
//
// PPTP (RFC 2637) is an old VPN protocol with no public-key cryptography at
// all. Logins use MS-CHAPv2, whose security comes down to a single DES key
// and has been broken since 2012, and traffic is encrypted with MPPE, which
// is RC4. There is nothing to negotiate or upgrade, so there is no list of
// algorithms to probe. What matters is finding PPTP servers, so they can be
// replaced.
//
// So this scanner only confirms a PPTP server is there, with one
// connection and no login:
//
//  1. Send a Start-Control-Connection-Request, the first message a PPTP
//     client sends.
//  2. A PPTP server answers with a Start-Control-Connection-Reply, which
//     also gives its host name, vendor and firmware revision.
//  3. Say goodbye politely (Stop-Control-Connection-Request) and close.
//
// The security policy classifies the result through the primitive "PPTP"
// (see pptpreport's registry.go), much as the IKE scanner handles IKEv1.
package pptp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/pptpreport"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// Scanner holds the settings for checking one PPTP server.
type Scanner struct {
	// Address is the "ip:port" to connect to.
	Address string

	// Timeout is how long to wait for the connection and the reply.
	Timeout time.Duration

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way
}

// Scan checks the server and returns the report. Problems are listed in
// the report rather than stopping the scan.
func (s *Scanner) Scan() *pptpreport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	report := &pptpreport.Report{
		ServerReply: "no answer",
		Primitives:  []string{},
		Notes:       []string{},
		Problems:    []string{},
	}

	reply, err := s.exchange()
	if err != nil {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		report.Problems = append(report.Problems, "the server did not answer like a PPTP server: "+err.Error())
		return report
	}

	report.ServerDetected = true
	report.ServerReply = describeResult(reply.resultCode)
	report.ProtocolVersion = fmt.Sprintf("%d.%d", reply.version>>8, reply.version&0xFF)
	report.HostName = reply.hostName
	report.Vendor = reply.vendor
	if reply.firmware != 0 {
		report.FirmwareRevision = fmt.Sprint(reply.firmware)
	}
	report.Security = "no public-key cryptography: MS-CHAPv2 login, MPPE (RC4) encryption"
	report.Primitives = append([]string{}, pptpreport.PPTPPrimitives...)
	report.Notes = append(report.Notes,
		"PPTP has no public-key cryptography, so there is no key exchange that could be made quantum-safe. "+
			"Logins use MS-CHAPv2, which comes down to a single DES key and has been broken since 2012, "+
			"and traffic is encrypted with MPPE, which is RC4.",
		"Replace PPTP with IKEv2/IPsec or a TLS-based VPN.",
		"The scanner only opened PPTP's control connection and closed it again; no login was attempted.")
	return report
}

// ---------------------------------------------------------------------------
// The PPTP conversation
// ---------------------------------------------------------------------------

// PPTP numbers we need (RFC 2637, section 2).
const (
	messageLength    = 156        // length of the start request and reply
	stopLength       = 16         // length of the stop request
	controlMessage   = 1          // PPTP message type for control messages
	magicCookie      = 0x1A2B3C4D // in every PPTP message
	startRequest     = 1          // Start-Control-Connection-Request
	startReply       = 2          // Start-Control-Connection-Reply
	stopRequest      = 3          // Stop-Control-Connection-Request
	protocolVersion1 = 0x0100     // PPTP version 1.0
)

// startReplyFields is what we keep from the server's reply.
type startReplyFields struct {
	version    uint16
	resultCode byte
	firmware   uint16
	hostName   string
	vendor     string
}

// exchange connects, sends the start request, reads the reply and then
// sends a stop request so the server can tidy up.
func (s *Scanner) exchange() (*startReplyFields, error) {
	conn, err := connect.Dial(s.Via, "tcp", s.Address, s.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return nil, err
	}

	if _, err := conn.Write(buildStartRequest()); err != nil {
		return nil, err
	}
	reply := make([]byte, messageLength)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("no PPTP answer (%w)", err)
	}
	fields, err := parseStartReply(reply)
	if err != nil {
		return nil, err
	}

	// Saying goodbye is only good manners, so errors do not matter.
	_, _ = conn.Write(buildStopRequest())
	return fields, nil
}

// buildStartRequest makes a Start-Control-Connection-Request:
//
//	length (2 bytes), message type (2), magic cookie (4),
//	control message type (2), reserved (2),
//	protocol version (2), reserved (2), framing capabilities (4),
//	bearer capabilities (4), maximum channels (2), firmware revision (2),
//	host name (64), vendor (64)
func buildStartRequest() []byte {
	message := make([]byte, messageLength)
	writeHeader(message, messageLength, startRequest)
	binary.BigEndian.PutUint16(message[12:], protocolVersion1)
	binary.BigEndian.PutUint32(message[16:], 3) // framing: asynchronous and synchronous
	binary.BigEndian.PutUint32(message[20:], 3) // bearer: analogue and digital
	copy(message[28:92], "clavesight")          // host name
	copy(message[92:156], "clavesight")         // vendor
	return message
}

// buildStopRequest makes a Stop-Control-Connection-Request with reason 1
// ("general request to clear the control connection").
func buildStopRequest() []byte {
	message := make([]byte, stopLength)
	writeHeader(message, stopLength, stopRequest)
	message[12] = 1 // reason
	return message
}

// writeHeader fills in the 12-byte header every PPTP control message has.
func writeHeader(message []byte, length int, controlType uint16) {
	binary.BigEndian.PutUint16(message[0:], uint16(length))
	binary.BigEndian.PutUint16(message[2:], controlMessage)
	binary.BigEndian.PutUint32(message[4:], magicCookie)
	binary.BigEndian.PutUint16(message[8:], controlType)
}

// parseStartReply checks a Start-Control-Connection-Reply and reads its
// fields. Its layout is the same as the request's, except that the
// reserved field after the version holds a result code and an error code.
func parseStartReply(reply []byte) (*startReplyFields, error) {
	if binary.BigEndian.Uint32(reply[4:]) != magicCookie {
		return nil, fmt.Errorf("the answer is not a PPTP message (it starts % x)", reply[:8])
	}
	if binary.BigEndian.Uint16(reply[0:]) != messageLength || binary.BigEndian.Uint16(reply[8:]) != startReply {
		return nil, errors.New("the server sent a PPTP message, but not the expected Start-Control-Connection-Reply")
	}
	return &startReplyFields{
		version:    binary.BigEndian.Uint16(reply[12:]),
		resultCode: reply[14],
		firmware:   binary.BigEndian.Uint16(reply[26:]),
		hostName:   cleanText(reply[28:92]),
		vendor:     cleanText(reply[92:156]),
	}, nil
}

// cleanText turns a fixed-size text field into a string: it stops at the
// first zero byte and drops anything unprintable.
func cleanText(field []byte) string {
	var text strings.Builder
	for _, b := range field {
		if b == 0 {
			break
		}
		if b >= 32 && b < 127 {
			text.WriteByte(b)
		}
	}
	return strings.TrimSpace(text.String())
}

// resultCodes explains the result codes of a Start-Control-Connection-Reply.
var resultCodes = map[byte]string{
	1: "accepted the control connection",
	2: "refused the control connection (general error)",
	3: "refused the control connection (one already exists from this address)",
	4: "refused the control connection (not authorised)",
	5: "refused the control connection (unsupported protocol version)",
}

// describeResult says in words what the server answered. Even a refusal
// proves the server speaks PPTP.
func describeResult(code byte) string {
	if text, found := resultCodes[code]; found {
		return text
	}
	return fmt.Sprintf("answered with result code %d", code)
}
