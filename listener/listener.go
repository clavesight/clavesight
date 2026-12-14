// Package listener is the front door of clavesight's listening mode
// (clavesight -listen). Instead of scanning a server, clavesight waits for
// clients to connect and reports what each one offers: TLS versions,
// cipher suites, key exchange groups (including post-quantum ones) and
// signature schemes, or SSH key exchange and host key algorithms.
//
// This is the server scan turned round. A client lists everything it
// supports in its first message, so there is nothing to probe: each
// connection is read once, described, and refused. The decoding is done by
// the protocol packages (tlsscan.ScanClient and sshscan.ScanClient), using
// the same tables and the same security policy as the server scan.
//
// Clients are handled one at a time, in the order they connect. Others
// wait in the operating system's queue meanwhile, which is fine for the
// few seconds each one takes.
//
// Clients that start in plain text and switch to TLS (STARTTLS: mail,
// LDAP, RDP, database and XMPP clients) are supported too. clavesight plays
// the server's part of the conversation up to "go ahead with TLS"
// (starttls.Accept), then reads the ClientHello as for any TLS client.
//
// IPsec VPN clients (IKE) use UDP, which has no connections, so they have
// their own loop, ServeIKE: each message is read, decoded by
// ikescan.ScanClient, and answered with "no proposal chosen".
package listener

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/protocols/ikescan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/starttls"
	"github.com/clavesight/clavesight/protocols/tlsscan"
	"github.com/clavesight/clavesight/report/ikereport"
	"github.com/clavesight/clavesight/report/sshreport"
	"github.com/clavesight/clavesight/report/tlsreport"
	"github.com/clavesight/clavesight/scanner"
)

// Protocol names accepted in Options.Protocol.
const (
	ProtocolAuto = scanner.ProtocolAuto
	ProtocolTLS  = scanner.ProtocolTLS
	ProtocolSSH  = scanner.ProtocolSSH
	ProtocolIKE  = scanner.ProtocolIKE // over UDP: see ServeIKE
)

// AllProtocols lists every value Options.Protocol accepts, for help text
// and checking the command line: auto, tls, ssh and the STARTTLS
// protocols (smtp, imap and so on).
func AllProtocols() []string {
	all := []string{ProtocolAuto, ProtocolTLS, ProtocolSSH, ProtocolIKE}
	for _, protocol := range starttls.Protocols {
		if starttls.CanAccept(protocol) { // not those only scanning knows
			all = append(all, protocol)
		}
	}
	return all
}

// UsesUDP says whether listening for this protocol on this port needs a
// UDP socket (and ServeIKE) rather than TCP (and Serve): when the protocol
// is "ike", or "auto" on IKE's ports, 500 and 4500.
func UsesUDP(protocol string, port string) bool {
	return protocol == ProtocolIKE || (protocol == ProtocolAuto || protocol == "") && (port == "500" || port == "4500")
}

// isSupported says whether Options.Protocol may be this value.
func isSupported(protocol string) bool {
	for _, known := range AllProtocols() {
		if known == protocol {
			return true
		}
	}
	return false
}

// greetingPorts says which protocol a client that sends nothing at first
// probably expects, by the port clavesight listens on. These protocols'
// servers speak first (a greeting), so their clients wait silently and
// cannot be recognised by what they send. A silent client on any other
// port is taken to be an SSH client waiting for the server's banner.
var greetingPorts = map[string]string{
	"21":   starttls.FTP,
	"25":   starttls.SMTP,
	"110":  starttls.POP3,
	"143":  starttls.IMAP,
	"587":  starttls.SMTP,
	"3306": starttls.MySQL,
}

// detectionWait is how long to wait for a client to speak first, when
// working out its protocol. TLS clients and most SSH clients speak at once.
// (It is a variable only so the tests can shorten it.)
var detectionWait = 2 * time.Second

// Options says how to handle clients.
type Options struct {
	// Protocol is "auto" (work it out from what the client sends first,
	// or from the port), "tls", "ssh", or a STARTTLS protocol such as
	// "smtp" (see AllProtocols).
	Protocol string

	// Count is how many clients to report on before stopping. 0 means
	// keep going until the program is stopped.
	Count int

	// Timeout is how long to wait for each client's messages.
	Timeout time.Duration

	// Policy classifies what the clients offer. If nil, the built-in
	// policy is used.
	Policy *policy.Policy
}

// Report is the result of one client connection. Normally exactly one of
// TLS, SSH and IKE is filled in. If the client could not be read at all (for
// example it sent something that is neither TLS nor SSH), neither is, and
// Problems says why.
//
// For a STARTTLS client, Protocol is "tls", StartTLS names the plain-text
// protocol (such as "smtp"), and StartTLSTranscript shows what each side
// said before TLS started.
type Report struct {
	// Mode is always "client", so JSON readers can tell these reports
	// from server scans.
	Mode               string                  `json:"mode"`
	ListeningOn        string                  `json:"listening_on"`
	Client             Client                  `json:"client"`
	Protocol           string                  `json:"protocol,omitempty"`
	StartTLS           string                  `json:"starttls,omitempty"`
	ProtocolDetection  string                  `json:"protocol_detection"`
	ConnectedAt        time.Time               `json:"connected_at"`
	StartTLSTranscript []string                `json:"starttls_transcript,omitempty"`
	TLS                *tlsreport.ClientReport `json:"tls,omitempty"`
	SSH                *sshreport.ClientReport `json:"ssh,omitempty"`
	IKE                *ikereport.ClientReport `json:"ike,omitempty"`
	Problems           []string                `json:"problems"`
	Policy             *policy.Info            `json:"policy"`
}

// Client says where a connection came from.
type Client struct {
	IPAddress string `json:"ip_address"`
	Port      string `json:"port"`
}

// How listening mode treats a failed Accept: wait acceptRetryWait and try
// again, giving up after maxAcceptFailures failures in a row.
const maxAcceptFailures = 30

// acceptRetryWait is a variable so that a test need not wait a second.
var acceptRetryWait = time.Second

// Serve accepts clients on listener and calls handle with the report on
// each one, as soon as it is ready. It returns after Count clients (nil
// error), when handle returns an error, or when the listener fails.
func Serve(listener net.Listener, options Options, handle func(*Report) error) error {
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	if options.Policy == nil {
		options.Policy = policy.Default()
	}
	if options.Protocol == "" {
		options.Protocol = ProtocolAuto
	}
	if !isSupported(options.Protocol) {
		return fmt.Errorf("listening mode does not support the protocol %q (use one of: %s)", options.Protocol, strings.Join(AllProtocols(), ", "))
	}
	if options.Protocol == ProtocolIKE {
		return errors.New("IKE uses UDP: listen with a UDP socket and ServeIKE")
	}
	_, listeningPort, _ := net.SplitHostPort(listener.Addr().String())

	failures := 0
	for handled := 0; options.Count == 0 || handled < options.Count; handled++ {
		conn, err := listener.Accept()
		if err != nil {
			// A passing problem (such as "too many open files") must not
			// end a listener left running for days: wait a moment and try
			// again. A closed listener, or a problem that keeps coming
			// back, does end it.
			failures++
			if errors.Is(err, net.ErrClosed) || failures > maxAcceptFailures {
				return err
			}
			time.Sleep(acceptRetryWait)
			handled-- // this attempt did not bring a client
			continue
		}
		failures = 0
		report := handleClient(conn, listener.Addr().String(), listeningPort, options)
		conn.Close()
		if err := handle(report); err != nil {
			return err
		}
	}
	return nil
}

// newReport starts the report on one client.
func newReport(listeningOn string, client net.Addr, securityPolicy *policy.Policy) *Report {
	report := &Report{
		Mode:        "client",
		ListeningOn: listeningOn,
		ConnectedAt: time.Now().UTC(),
		Problems:    []string{},
		Policy:      securityPolicy.Info(),
	}
	if host, port, err := net.SplitHostPort(client.String()); err == nil {
		report.Client = Client{IPAddress: host, Port: port}
	}
	return report
}

// handleClient reads one client and builds its report.
func handleClient(conn net.Conn, listeningOn string, listeningPort string, options Options) *Report {
	report := newReport(listeningOn, conn.RemoteAddr(), options.Policy)

	// One buffered reader for everything, so the bytes looked at to
	// detect the protocol are still there for the protocol package.
	// Never read from conn directly after this: the reader may already hold
	// the start of the ClientHello.
	reader := bufio.NewReader(conn)

	protocol, how, err := detectProtocol(conn, reader, options.Protocol, listeningPort)
	report.ProtocolDetection = how
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report
	}

	// The client now has the full timeout to send its messages.
	_ = conn.SetDeadline(time.Now().Add(options.Timeout))

	switch {
	case starttls.IsSupported(protocol):
		// Play the server's part of the plain-text start, then read the
		// ClientHello that follows.
		report.Protocol, report.StartTLS = ProtocolTLS, protocol
		accepted, err := starttls.Accept(conn, reader, protocol)
		report.StartTLSTranscript = accepted.Transcript
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			return report
		}
		if accepted.DirectTLS {
			report.ProtocolDetection += "; the client then started TLS straight away, without the plain-text exchange"
		}
		report.TLS = tlsscan.ScanClient(accepted.Reader, accepted.Writer)
		options.Policy.ApplyTLSClient(report.TLS)
	case protocol == ProtocolTLS:
		report.Protocol = protocol
		report.TLS = tlsscan.ScanClient(reader, conn)
		options.Policy.ApplyTLSClient(report.TLS)
	case protocol == ProtocolSSH:
		report.Protocol = protocol
		report.SSH = sshscan.ScanClient(reader, conn)
		options.Policy.ApplySSHClient(report.SSH)
	}
	return report
}

// detectProtocol works out what the client speaks, from the first bytes it
// sends, or from the port if it sends nothing:
//
//   - A TLS client always speaks first, with a handshake record, whose
//     first byte is 22 (or, for very old clients, an SSL 2.0-style hello
//     with the top bit of the first byte set).
//   - An SSH client usually sends its banner, "SSH-...", at once.
//   - Clients of the binary STARTTLS protocols speak first too, each in
//     its own recognisable way: SQL Server's pre-login message (TDS packet
//     type 0x12), RDP's connection request (TPKT version 3), LDAP's BER
//     message (0x30), PostgreSQL's 8-byte SSLRequest, and XMPP's XML
//     stream opening.
//   - Clients of SMTP, IMAP, POP3, FTP and MySQL wait for the server's
//     greeting, so they send nothing. A silent client on one of those
//     protocols' usual ports (greetingPorts) is taken to speak it; on any
//     other port, it is taken to be an SSH client waiting for the server's
//     banner (as PuTTY does).
//
// It returns the protocol (tls, ssh, or a STARTTLS protocol such as smtp)
// and a sentence saying how it was decided.
func detectProtocol(conn net.Conn, reader *bufio.Reader, chosen string, listeningPort string) (string, string, error) {
	if chosen != ProtocolAuto {
		return chosen, "chosen by user", nil
	}

	_ = conn.SetReadDeadline(time.Now().Add(detectionWait))
	first, err := reader.Peek(1)
	var timeout net.Error
	switch {
	case err != nil && errors.As(err, &timeout) && timeout.Timeout():
		if protocol, found := greetingPorts[listeningPort]; found {
			return protocol, fmt.Sprintf("the client sent nothing at first, waiting for a greeting; guessed from the port number (%s usually uses %s); use -protocol to override",
				listeningPort, strings.ToUpper(protocol)), nil
		}
		return ProtocolSSH, "the client sent nothing at first, as SSH clients that wait for the server's banner do; use -protocol for other clients that wait for a greeting (smtp, imap, pop3, ftp, mysql)", nil
	case err != nil:
		return "", "client closed the connection before sending anything", fmt.Errorf("the client sent nothing: %v", err)
	case first[0] == 22 || first[0]&0x80 != 0:
		return ProtocolTLS, "detected from the client's first message (a TLS handshake)", nil
	case first[0] == 0x12:
		return starttls.MSSQL, "detected from the client's first message (a SQL Server pre-login message)", nil
	case first[0] == 0x03:
		return starttls.RDP, "detected from the client's first message (an RDP connection request)", nil
	case first[0] == 0x30:
		return starttls.LDAP, "detected from the client's first message (an LDAP message)", nil
	}

	// The rest need a few more bytes. Peek waits for them (or for the
	// detection deadline) and returns what it has.
	start, _ := reader.Peek(8)
	text := string(start)
	switch {
	case strings.HasPrefix(text, "SSH-"):
		return ProtocolSSH, "detected from the client's banner (SSH)", nil
	case strings.HasPrefix(text, "<?xml") || strings.HasPrefix(text, "<stream"):
		return starttls.XMPP, "detected from the client's first message (an XMPP stream opening)", nil
	case len(start) == 8 && binary.BigEndian.Uint32(start[0:4]) == 8 && isPostgresRequest(binary.BigEndian.Uint32(start[4:8])):
		return starttls.Postgres, "detected from the client's first message (a PostgreSQL SSLRequest)", nil
	}
	return "", "not recognised", fmt.Errorf("the client sent something clavesight does not recognise (it starts % x); "+
		"if it is a STARTTLS client, give its protocol with -protocol", start)
}

// isPostgresRequest says whether a number is one of PostgreSQL's requests
// to start encryption: SSLRequest (80877103) or GSSENCRequest (80877104).
func isPostgresRequest(code uint32) bool {
	return code == 80877103 || code == 80877104
}

// ---------------------------------------------------------------------------
// IKE (UDP)
// ---------------------------------------------------------------------------

// ServeIKE reads IKE clients' first messages from a UDP socket, answers
// each with "no proposal chosen", and calls handle with the report on each
// client. It returns after Count clients (nil error), when handle returns
// an error, or when the socket fails.
//
// UDP can lose messages, so clients send their first message again if no
// answer comes. A repeat (same initiator SPI) is answered again but not
// reported again.
func ServeIKE(conn net.PacketConn, options Options, handle func(*Report) error) error {
	if options.Policy == nil {
		options.Policy = policy.Default()
	}
	how := "chosen by user"
	if options.Protocol != ProtocolIKE {
		how = "guessed from the port number (IKE uses UDP); use -protocol to override"
	}

	answered := map[string][]byte{} // initiator SPI -> the reply sent
	buffer := make([]byte, 65536)
	for handled := 0; options.Count == 0 || handled < options.Count; {
		n, client, err := conn.ReadFrom(buffer)
		if err != nil {
			return err
		}
		datagram := append([]byte{}, buffer[:n]...)

		// A repeat of a message already answered?
		spi := ikescan.InitiatorSPI(datagram)
		if reply, found := answered[spi]; found && spi != "" {
			if reply != nil {
				_, _ = conn.WriteTo(reply, client)
			}
			continue
		}

		ikeReport, reply := ikescan.ScanClient(datagram)
		if reply != nil {
			_, _ = conn.WriteTo(reply, client)
		}
		if len(answered) > 1000 {
			answered = map[string][]byte{} // forget old attempts now and then
		}
		answered[spi] = reply

		report := newReport(conn.LocalAddr().String(), client, options.Policy)
		report.Protocol = ProtocolIKE
		report.ProtocolDetection = how
		report.IKE = ikeReport
		options.Policy.ApplyIKEClient(report.IKE)
		handled++
		if err := handle(report); err != nil {
			return err
		}
	}
	return nil
}

// Reclassify classifies a client report again with a policy; see
// scanner.Reclassify.
func Reclassify(report *Report, pol *policy.Policy) {
	if report.TLS != nil {
		pol.ApplyTLSClient(report.TLS)
	}
	if report.SSH != nil {
		pol.ApplySSHClient(report.SSH)
	}
	if report.IKE != nil {
		pol.ApplyIKEClient(report.IKE)
	}
}
