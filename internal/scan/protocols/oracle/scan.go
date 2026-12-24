// Package oracle checks an Oracle Database listener on its plain,
// non-TLS port (usually 1521).
//
// Oracle Net (also called TNS) on that port does not use TLS. Connections
// are protected by Oracle's own Native Network Encryption (NNE), or not at
// all. NNE agrees its keys with a classic Diffie-Hellman exchange that is
// not authenticated (no certificates) and cannot be configured, so there is
// no list of asymmetric algorithms to probe, unlike TLS or IKE. Neither
// choice is quantum-safe. For TLS, Oracle uses a separate "TCPS" endpoint
// (often port 2484), which the TLS scanner handles.
//
// So this scanner only confirms an Oracle listener is there, with one
// connection:
//
//  1. Send a TNS CONNECT packet asking for a made-up service name.
//  2. An Oracle listener answers with a REFUSE packet saying the service is
//     unknown (error 12514). Any TNS answer proves it is Oracle Net.
//
// Telling NNE apart from no encryption would need a valid service name,
// which a scanner cannot discover, so the report says "either". The
// security policy classifies the result through the primitive "Oracle-NNE"
// (see registry.go), much as the IKE scanner handles IKEv1.
package oracle

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/oraclereport"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// Scanner holds the settings for checking one Oracle listener.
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
func (s *Scanner) Scan() *oraclereport.Report {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	report := &oraclereport.Report{
		ListenerReply: "no answer",
		Primitives:    []string{},
		Notes:         []string{},
		Problems:      []string{},
	}

	reply, err := s.exchange()
	if err != nil {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		report.Problems = append(report.Problems, "the server did not answer like an Oracle listener: "+err.Error())
		return report
	}

	report.ListenerDetected = true
	report.ListenerReply = describeReply(reply)
	report.ListenerVersion = versionFromVSNNUM(valueAfter(reply.text, "VSNNUM="))
	report.Encryption = "Native Network Encryption or none"
	report.Primitives = append([]string{}, oraclereport.NNEPrimitives...)
	report.Notes = append(report.Notes,
		"Oracle Net on this port does not use TLS. Connections are protected by Oracle's Native Network Encryption (NNE), "+
			"or not at all. Telling which needs a valid service name, which Clavesight does not use.",
		"NNE agrees its keys with a classic Diffie-Hellman exchange that is not authenticated (no certificates), "+
			"so it is open to man-in-the-middle attacks and is not quantum-safe. Oracle offers no post-quantum option for NNE.",
		"For TLS, Oracle uses a separate TCPS endpoint, often port 2484: scan that too. "+
			"Oracle 26ai offers post-quantum (ML-KEM) key exchange there.",
		"The probe asked for a made-up service name, so the listener's log shows one refused connection.")
	return report
}

// ---------------------------------------------------------------------------
// The TNS conversation
// ---------------------------------------------------------------------------

// TNS packet types we send or understand.
const (
	packetConnect  = 1
	packetAccept   = 2
	packetRefuse   = 4
	packetRedirect = 5
	packetResend   = 11
)

// probeService is the made-up service name we ask for. A real listener
// does not know it, and says so.
const probeService = "clavesight-probe"

// tnsReply is what we keep from the listener's answer.
type tnsReply struct {
	packetType byte
	text       string // the readable text in the reply, if any
}

// exchange connects, sends the CONNECT packet and reads the listener's
// answer. If the listener asks us to send it again (RESEND), we do.
func (s *Scanner) exchange() (*tnsReply, error) {
	conn, err := connect.Dial(s.Via, "tcp", s.Address, s.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return nil, err
	}

	packet := buildConnect(probeService)
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := conn.Write(packet); err != nil {
			return nil, err
		}
		reply, err := readReply(conn)
		if err != nil {
			return nil, err
		}
		if reply.packetType != packetResend {
			return reply, nil
		}
	}
	return nil, errors.New("the server kept asking for the request to be sent again")
}

// buildConnect makes a TNS CONNECT packet asking for the given service.
//
// The packet is an 8-byte header followed by the fixed connect fields (50
// bytes) and then the connect string, which says what we want in Oracle's
// bracketed "(NAME=value)" format:
//
//	header:  length (2 bytes), checksum (2), type (1), reserved (1),
//	         header checksum (2)
//	connect: our TNS version, the oldest version we accept, service
//	         options, session and transport data unit sizes, protocol
//	         characteristics, line turnaround, the number 1 (so the server
//	         can tell our byte order), the connect string's length and
//	         where it starts, the most connect data we accept, two flag
//	         bytes, and 24 bytes of tracing fields left at zero
//
// The connect string is kept short (under 230 bytes), so it fits in this
// one packet.
func buildConnect(service string) []byte {
	connectData := "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=" + service + ")" +
		"(CID=(PROGRAM=clavesight)(HOST=clavesight)(USER=clavesight))))"
	const headerLength = 8
	const fixedLength = 50
	dataOffset := headerLength + fixedLength

	packet := make([]byte, dataOffset, dataOffset+len(connectData))
	binary.BigEndian.PutUint16(packet[0:], uint16(dataOffset+len(connectData))) // packet length
	packet[4] = packetConnect

	fields := packet[headerLength:]
	binary.BigEndian.PutUint16(fields[0:], 0x013A)                    // our version (314)
	binary.BigEndian.PutUint16(fields[2:], 0x012C)                    // oldest version we accept (300)
	binary.BigEndian.PutUint16(fields[4:], 0x0000)                    // service options
	binary.BigEndian.PutUint16(fields[6:], 0x0800)                    // session data unit size
	binary.BigEndian.PutUint16(fields[8:], 0x7FFF)                    // transport data unit size
	binary.BigEndian.PutUint16(fields[10:], 0x7F08)                   // protocol characteristics
	binary.BigEndian.PutUint16(fields[12:], 0x0000)                   // line turnaround
	binary.BigEndian.PutUint16(fields[14:], 0x0001)                   // the number 1, for byte order
	binary.BigEndian.PutUint16(fields[16:], uint16(len(connectData))) // connect string length
	binary.BigEndian.PutUint16(fields[18:], uint16(dataOffset))       // where it starts
	// fields[20:24]: most connect data we accept (0: no limit given)
	fields[24] = 0x41 // connect flags
	fields[25] = 0x41
	// fields[26:50]: tracing fields, left at zero

	return append(packet, connectData...)
}

// readReply reads one TNS packet and keeps its type and readable text.
func readReply(conn net.Conn) (*tnsReply, error) {
	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("no TNS answer (%w)", err)
	}
	length := int(binary.BigEndian.Uint16(header[0:]))
	packetType := header[4]
	if length < 8 || !knownReplyType(packetType) {
		return nil, fmt.Errorf("the answer is not a TNS packet (it starts % x)", header)
	}

	body := make([]byte, length-8)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("the TNS answer was cut short (%w)", err)
	}
	return &tnsReply{packetType: packetType, text: readableText(body)}, nil
}

// knownReplyType says whether a packet type is one a listener sends in
// answer to a CONNECT.
func knownReplyType(packetType byte) bool {
	switch packetType {
	case packetAccept, packetRefuse, packetRedirect, packetResend:
		return true
	}
	return false
}

// readableText returns the part of a reply that starts with "(", which is
// where the listener's bracketed text (such as its error) begins, or "".
func readableText(body []byte) string {
	start := strings.IndexByte(string(body), '(')
	if start < 0 {
		return ""
	}
	return string(body[start:])
}

// ---------------------------------------------------------------------------
// Making sense of the reply
// ---------------------------------------------------------------------------

// listenerErrors explains the error numbers a listener usually gives.
var listenerErrors = map[string]string{
	"12514": "unknown service",
	"12505": "unknown SID",
	"1189":  "remote command not allowed",
}

// describeReply says in words what the listener answered.
func describeReply(reply *tnsReply) string {
	switch reply.packetType {
	case packetRefuse:
		code := valueAfter(reply.text, "ERR=")
		if code == "" {
			return "refused the connection"
		}
		if meaning, found := listenerErrors[code]; found {
			if code == "12514" {
				return "refused the connection (error 12514: " + meaning + "), as expected"
			}
			return "refused the connection (error " + code + ": " + meaning + ")"
		}
		return "refused the connection (error " + code + ")"
	case packetAccept:
		return "accepted the connection (unexpected: a service with the probe's made-up name exists)"
	case packetRedirect:
		return "redirected the connection to another address"
	}
	return fmt.Sprintf("answered with TNS packet type %d", reply.packetType)
}

// valueAfter finds "NAME=value" in the listener's bracketed text and
// returns the value (up to the next ")"), or "" if it is not there.
func valueAfter(text string, name string) string {
	start := strings.Index(text, name)
	if start < 0 {
		return ""
	}
	value := text[start+len(name):]
	if end := strings.IndexByte(value, ')'); end >= 0 {
		value = value[:end]
	}
	return value
}

// versionFromVSNNUM turns the listener's VSNNUM (its version packed into
// one decimal number) into the usual dotted form. For example 186646784,
// which is 0x0B200100, is version 11.2.0.1.0. Current listeners send 0 to
// hide their version; that, or anything unreadable, gives "".
//
// Oracle 18c changed the layout along with what the parts mean, so 19.3 is
// 0x13030000 (python-oracledb's _get_version_tuple reads both).
func versionFromVSNNUM(vsnnum string) string {
	number, err := strconv.ParseUint(vsnnum, 10, 32)
	if err != nil || number == 0 {
		return ""
	}
	if number>>24 >= 18 {
		return fmt.Sprintf("%d.%d.%d.%d.%d",
			number>>24,        // release
			(number>>16)&0xFF, // release update
			(number>>12)&0xF,  // revision
			(number>>4)&0xFF,  // increment
			number&0xF)        // extension
	}
	return fmt.Sprintf("%d.%d.%d.%d.%d",
		number>>24,        // major version
		(number>>20)&0xF,  // release
		(number>>12)&0xFF, // update
		(number>>8)&0xF,   // port release
		number&0xFF)       // port update
}
