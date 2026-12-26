// Package listener is the front door of clavesight's listening mode
// (clavesight listen). Instead of scanning a server, clavesight waits for
// clients to connect and reports what each one offers: TLS versions,
// cipher suites, key exchange groups (including post-quantum ones) and
// signature schemes, or SSH key exchange and host key algorithms.
//
// This is the server scan turned round. A client lists everything it
// supports in its first message, so there is nothing to probe: each
// connection is read once, described, and refused. TLS is decoded by
// tlsscan.ScanClient; every other protocol says itself how it
// is recognised and read (protocol.StreamListener), so this package names
// none of them. The same tables are used as in the server scan.
//
// Clients are handled one at a time, in the order they connect. Others
// wait in the operating system's queue meanwhile, which is fine for the
// few seconds each one takes.
//
// Clients that start in plain text and switch to TLS (STARTTLS: mail,
// news, chat, LDAP, RDP and database clients) are supported too. clavesight plays
// the server's part of the conversation up to "go ahead with TLS"
// (starttls.Accept), then reads the ClientHello as for any TLS client.
//
// Some clients, such as IPsec VPN clients (IKE), use UDP, which has no
// connections, so they have their own loop, ServeUDP: each message is read
// and answered by the protocol's own package (protocol.DatagramListener).
package listener

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/dtls"
	"github.com/clavesight/clavesight/internal/scan/protocols/ike"
	"github.com/clavesight/clavesight/internal/scan/protocols/openvpn"
	"github.com/clavesight/clavesight/internal/scan/protocols/ssh"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/scan/protocols/vnc"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/util/crash"
)

// Protocol names accepted in Options.Protocol.
const (
	ProtocolAuto = scanner.ProtocolAuto
	ProtocolTLS  = scanner.ProtocolTLS
)

// subjects are the checks there are, which say what of a client's offer could not be
// read.
var subjects = list.All()

// streams are what reads clients over TCP, beside TLS, and datagrams what reads them over
// UDP. (They are variables so that a test can add a made-up one.)
var (
	streams   = []protocol.StreamListener{ssh.Listening{}, vnc.Listening{}, openvpn.Listening{}}
	datagrams = []protocol.DatagramListener{ike.Listening{}, dtls.Listening{}, openvpn.Listening{}}
)

// AllProtocols lists every value Options.Protocol accepts, for help text
// and checking the command line: auto, tls, those of the tables above (ssh, vnc, openvpn, ike, dtls)
// and the STARTTLS protocols (smtp, imap and so on).
func AllProtocols() []string {
	all := []string{ProtocolAuto, ProtocolTLS}
	for _, stream := range streams {
		all = append(all, stream.Name())
	}
	for _, datagram := range datagrams {
		if !slices.Contains(all, datagram.Name()) { // OpenVPN is in both
			all = append(all, datagram.Name())
		}
	}
	for _, protocol := range starttls.Protocols() {
		all = append(all, protocol.Name)
	}
	return all
}

// udpListener gives what reads this protocol over UDP: the one
// named, or in automatic mode the one whose usual port this is.
func udpListener(protocol, port string) (protocol.DatagramListener, bool) {
	for _, listener := range datagrams {
		if protocol == listener.Name() ||
			(protocol == ProtocolAuto || protocol == "") && slices.Contains(listener.UDPPorts(), port) {
			return listener, true
		}
	}
	return nil, false
}

// UsesUDP says whether listening for this protocol on this port needs a
// UDP socket (and ServeUDP) rather than TCP (and Serve): when the protocol
// is one read over UDP, or "auto" on such a protocol's ports (IKE's are 500
// and 4500).
func UsesUDP(protocol string, port string) bool {
	_, found := udpListener(protocol, port)
	return found
}

// ClientsName is what the program says it is waiting for on a UDP socket
// ("IKE (VPN)").
func ClientsName(protocol, port string) string {
	if listener, found := udpListener(protocol, port); found {
		return listener.ClientsName()
	}
	return protocol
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

// greetsOnPort says which protocol a client that sends nothing at first
// probably expects, by the port clavesight listens on: one whose servers speak
// first (a greeting), so that their clients wait silently and cannot be
// recognised by what they send. A silent client on any other port is taken to
// be an SSH client waiting for the server's banner.
func greetsOnPort(port string) (string, bool) {
	number, err := strconv.Atoi(port)
	if err != nil {
		return "", false
	}
	protocol, found := starttls.OnPort(number)
	return protocol.Name, found && protocol.Greets != nil
}

// withKey gives the listener the clients' key, if it is of a kind that can use one.
func withKey[L any](listener L, key any) L {
	if keyed, ok := any(listener).(protocol.Keyed); ok && key != nil {
		return keyed.WithKey(key).(L)
	}
	return listener
}

// guessedFromPort is the sentence the report gives for such a client.
func guessedFromPort(port, protocol string) string {
	return fmt.Sprintf("the client sent nothing at first, waiting for a greeting; guessed from the port number (%s usually uses %s); use --protocol NAME to override",
		port, strings.ToUpper(protocol))
}

// detectionWait is how long to wait for a client to speak first, when
// working out its protocol. TLS clients and most SSH clients speak at once.
// (It is a variable only so the tests can shorten it.)
var detectionWait = 2 * time.Second

// Options says how to handle clients.
type Options struct {
	// Protocol is "auto" (work it out from what the client sends first,
	// or from the port), "tls", a client subject's name such as "ssh", or
	// a STARTTLS protocol such as
	// "smtp" (see AllProtocols).
	Protocol string

	// Count is how many clients to report on before stopping. 0 means
	// keep going until the program is stopped.
	Count int

	// Timeout is how long to wait for each client's messages.
	Timeout time.Duration

	// Key is the shared key of the clients, for a protocol that is protocol.Keyed: an
	// *openvpn.Key, or nil.
	Key any
}

// How listening mode treats a failed Accept: wait acceptRetryWait and try
// again, giving up after maxAcceptFailures failures in a row.
const maxAcceptFailures = 30

// acceptRetryWait is a variable so that a test need not wait a second.
var acceptRetryWait = time.Second

// Serve accepts clients on listener and calls handle with the report on
// each one, as soon as it is ready. It returns after Count clients (nil
// error), when handle returns an error, or when the listener fails.
func Serve(listener net.Listener, options Options, handle func(*netreport.Client) error) error {
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	if options.Protocol == "" {
		options.Protocol = ProtocolAuto
	}
	if !isSupported(options.Protocol) {
		return fmt.Errorf("listening mode does not support the protocol %q (use one of: %s)", options.Protocol, strings.Join(AllProtocols(), ", "))
	}
	for _, udp := range datagrams {
		if options.Protocol == udp.Name() {
			return errors.New(strings.ToUpper(udp.Name()) + " uses UDP: listen with a UDP socket and ServeUDP")
		}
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
		var report *netreport.Client
		fault := crash.Catch(func() {
			report = handleClient(conn, listener.Addr().String(), listeningPort, options)
		})
		if fault != nil {
			report = faultReport(listener.Addr().String(), conn.RemoteAddr(), fault)
			report.Coverage = clientCoverage(report, options.Timeout)
		}
		conn.Close()
		if err := handle(report); err != nil {
			return err
		}
	}
	return nil
}

// newReport starts the report on one client.
func newReport(listeningOn string, client net.Addr) *netreport.Client {
	report := &netreport.Client{
		Mode:        "client",
		ListeningOn: listeningOn,
		ConnectedAt: time.Now().UTC().Truncate(time.Second),
		Problems:    []string{},
	}
	if host, port, err := net.SplitHostPort(client.String()); err == nil {
		report.Client = netreport.ClientAddress{IPAddress: host, Port: scalar.ParsePort(port)}
	}
	return report
}

// faultReport is the report on a client whose reading hit a fault in the
// scanner: it says so, and listening goes on.
func faultReport(listeningOn string, client net.Addr, fault error) *netreport.Client {
	report := newReport(listeningOn, client)
	report.Problems = append(report.Problems, fault.Error())
	return report
}

// handleClient reads one client and builds its report.
func handleClient(conn net.Conn, listeningOn string, listeningPort string, options Options) *netreport.Client {
	report := newReport(listeningOn, conn.RemoteAddr())
	// Whichever way this returns, say how much was read.
	defer func() { report.Coverage = clientCoverage(report, options.Timeout) }()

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
		report.StartTLS, report.StartTLSTranscript = accepted.Protocol, accepted.Transcript
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			return report
		}
		if accepted.DirectTLS {
			report.ProtocolDetection += "; the client then started TLS straight away, without the plain-text exchange"
		}
		report.TLS = tlsscan.ScanClient(accepted.Reader, accepted.Writer)
	case protocol == ProtocolTLS:
		report.Protocol = protocol
		report.TLS = tlsscan.ScanClient(reader, conn)
	default:
		for _, listener := range streams {
			if listener.Name() == protocol {
				report.Protocol = protocol
				listener = withKey(listener, options.Key)
				listener.ReadClient(report, reader, conn)
			}
		}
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
//     message (0x30) and PostgreSQL's 8-byte SSLRequest. So do those of
//     XMPP (an XML stream opening) and IRC (one of a few commands).
//   - Clients of SMTP, LMTP, IMAP, POP3, ManageSieve, NNTP, FTP and MySQL wait for the server's
//     greeting, so they send nothing. A silent client on one of those
//     protocols' usual ports (greetsOnPort) is taken to speak it; on any
//     other port, it is taken to be an SSH client waiting for the server's
//     banner (as PuTTY does).
//
// It returns the protocol (tls, a client subject's such as ssh, or a
// STARTTLS protocol such as smtp)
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
		if protocol, found := greetsOnPort(listeningPort); found {
			return protocol, guessedFromPort(listeningPort, protocol), nil
		}
		for _, listener := range streams {
			if slices.Contains(listener.SilentPorts(), listeningPort) {
				return listener.Name(), guessedFromPort(listeningPort, listener.Name()), nil
			}
		}
		for _, listener := range streams {
			if reason := listener.SilentReason(); reason != "" {
				return listener.Name(), reason, nil
			}
		}
		return "", "not recognised", fmt.Errorf("the client sent nothing; give its protocol with --protocol NAME (such as smtp)")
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
	for _, listener := range streams {
		if detected, yes := listener.StartedBy(start); yes {
			return listener.Name(), detected, nil
		}
	}
	switch {
	case strings.HasPrefix(text, "<?xml") || strings.HasPrefix(text, "<stream"):
		return starttls.XMPP, "detected from the client's first message (an XMPP stream opening)", nil
	case slices.ContainsFunc([]string{"CAP LS", "STARTTLS", "NICK ", "USER ", "PASS "}, func(command string) bool { return strings.HasPrefix(strings.ToUpper(text), command) }):
		return starttls.IRC, "detected from the client's first message (an IRC command)", nil
	case len(start) == 8 && binary.BigEndian.Uint32(start[0:4]) == 8 && isPostgresRequest(binary.BigEndian.Uint32(start[4:8])):
		return starttls.Postgres, "detected from the client's first message (a PostgreSQL SSLRequest)", nil
	}
	return "", "not recognised", fmt.Errorf("the client sent something Clavesight does not recognise (it starts % x); "+
		"if it is a STARTTLS client, give its protocol with --protocol NAME (such as smtp)", start)
}

// isPostgresRequest says whether a number is one of PostgreSQL's requests
// to start encryption: SSLRequest (80877103) or GSSENCRequest (80877104).
func isPostgresRequest(code uint32) bool {
	return code == 80877103 || code == 80877104
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

// ServeUDP reads clients' first messages from a UDP socket, answers each as
// its protocol says (IKE: "no proposal chosen"), and calls handle
// with the report on each client. It returns after Count clients (nil
// error), when handle returns an error, or when the socket fails.
//
// UDP can lose messages, so clients send their first message again if no
// answer comes. A repeat (same conversation) is answered again but not
// reported again.
func ServeUDP(conn net.PacketConn, options Options, handle func(*netreport.Client) error) error {
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	listener, found := udpListener(options.Protocol, port)
	how := "chosen by user"
	if !found {
		// Any port may be served in automatic mode: the first UDP
		// protocol is assumed.
		all := datagrams
		if len(all) == 0 {
			return errors.New("no protocol is read over UDP")
		}
		listener = all[0]
	}
	if options.Protocol != listener.Name() {
		how = listener.PortReason()
	}

	listener = withKey(listener, options.Key)
	answered := map[string][]byte{} // conversation -> the reply sent
	parts := gathering{timeout: options.Timeout, held: map[string]*held{}}
	parts.gatherer, _ = listener.(protocol.DatagramGatherer)
	buffer := make([]byte, 65536)
	for handled := 0; options.Count == 0 || handled < options.Count; {
		datagram, client, err := parts.next(conn, buffer)
		if err != nil {
			return err
		}
		if datagram == nil {
			continue
		}

		// A repeat of a message already answered?
		conversation := listener.Conversation(datagram)
		if reply, found := answered[conversation]; found && conversation != "" {
			if reply != nil {
				_, _ = conn.WriteTo(reply, client)
			}
			continue
		}

		report := newReport(conn.LocalAddr().String(), client)
		report.Protocol = listener.Name()
		report.ProtocolDetection = how
		var reply []byte
		if fault := crash.Catch(func() { reply = listener.ReadDatagram(report, datagram) }); fault != nil {
			report = faultReport(conn.LocalAddr().String(), client, fault)
			report.Coverage = clientCoverage(report, options.Timeout)
			report.Protocol, report.ProtocolDetection = listener.Name(), how
		}
		if reply != nil {
			_, _ = conn.WriteTo(reply, client)
		}
		if len(answered) > 1000 {
			answered = map[string][]byte{} // forget old attempts now and then
		}
		answered[conversation] = reply

		report.Coverage = clientCoverage(report, options.Timeout)
		handled++
		if err := handle(report); err != nil {
			return err
		}
	}
	return nil
}

// clientCoverage says whether a client's offer was read in full: it was not
// if anything went wrong while reading it.
func clientCoverage(report *netreport.Client, timeout time.Duration) *coverage.Client {
	problems := len(report.Problems)
	for _, s := range subjects.Clients {
		problems += len(s.Problems(report))
	}
	c := &coverage.Client{Complete: problems == 0, Incomplete: []string{},
		Options: coverage.ClientOptions{TimeoutSeconds: timeout.Seconds()}}
	if problems > 0 {
		c.Incomplete = append(c.Incomplete, coverage.NotReadInFull)
	}
	return c
}
