// Package scanner is the front door of clavesight. It looks up the target,
// works out which protocol the server speaks, runs the right scanner, and
// wraps the result in one report.
//
// The protocol scanners live in their own packages, all in the protocols
// folder:
//
//	tlsscan    - TLS (HTTPS and other TLS services)
//	ikescan    - IKE (IPsec VPNs), over UDP
//	oraclescan - Oracle Database's plain (non-TLS) Oracle Net port; Oracle's
//	             TLS port (TCPS) is scanned by tlsscan
//	subject/   - the protocols that are subjects (see package subject),
//	             such as PPTP VPN servers: each scans itself, and the
//	             scanner finds them through subject/list
//	starttls   - the plain-text start of services that switch to TLS on
//	             request (mail, LDAP, RDP and so on); tlsscan does the rest
//
// To add another protocol later, write a new package in the protocols
// folder with a Scanner and a Report like those, add a field for it to
// Report below, and add a case to Scan.
package scanner

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// Protocol names, as used on the command line and in the report. The
// STARTTLS protocols (smtp, ldap, rdp and so on) are listed in the starttls
// package and can be used here too.
//
// The names a policy file also uses come from the policy package, so that the
// two cannot differ.
const (
	ProtocolAuto = "auto"
	ProtocolTLS  = policy.ProtocolTLS

	// ProtocolQUIC is TLS 1.3 inside QUIC, over UDP (HTTP/3 and others).
	ProtocolQUIC = netreport.ProtocolQUIC

	// ProtocolDTLS is TLS over UDP (CoAP, some VPN data channels).
	ProtocolDTLS = netreport.ProtocolDTLS
)

// errCannotConnect marks the failure to reach a server at all, which decides
// whether a protocol over UDP is tried instead.
var errCannotConnect = errors.New("cannot connect")

// AllProtocols lists every value Options.Protocol accepts, for help text.
func AllProtocols() []string {
	names := []string{ProtocolAuto, ProtocolTLS}
	for _, scannable := range list.All().Scannables() { // the protocols that are subjects
		names = append(names, scannable.Protocol())
	}
	for _, carrier := range list.All().Carriers {
		names = append(names, carrier.Protocol())
	}
	return append(names, starttls.Protocols...)
}

// portHints says which STARTTLS protocol a silent server on a well-known
// port probably speaks. (Servers that greet us are recognised by their
// greeting instead; see detectProtocol.)
var portHints = map[string]string{
	"389":  starttls.LDAP,       // LDAP
	"3268": starttls.LDAP,       // Active Directory Global Catalog
	"3389": starttls.RDP,        // Remote Desktop
	"5432": starttls.Postgres,   // PostgreSQL
	"3306": starttls.MySQL,      // MySQL / MariaDB (normally detected from the greeting)
	"1433": starttls.MSSQL,      // Microsoft SQL Server
	"5222": starttls.XMPP,       // XMPP client connections
	"5269": starttls.XMPPServer, // XMPP server-to-server connections
	"6667": starttls.IRC,        // IRC (servers that wait for the client; most greet with a NOTICE)
}

// lmtpPort is where Dovecot's LMTP service usually listens. Its greeting
// ("220 host Dovecot ready.") does not say LMTP, so the port decides.
const lmtpPort = "24"

// Options says what to scan and how.
type Options struct {
	// Host is the host name or IP address to scan.
	Host string

	// Port is the TCP port, for example "443".
	Port string

	// Protocol is "auto" (work it out), "tls", "ssh", or a STARTTLS
	// protocol such as "smtp" (see AllProtocols).
	Protocol string

	// ServerName is the name to send in TLS Server Name Indication. If
	// empty, Host is used (unless it is an IP address). It is also the
	// domain for XMPP. Ignored for SSH.
	ServerName string

	// Timeout is how long to wait for each connection and reply.
	Timeout time.Duration

	// Policy classifies what the scan finds. If nil, the built-in policy
	// is used.
	Policy *policy.Policy

	// FollowRedirects says whether to scan the server an HTTPS redirect
	// points to, if it is in the same domain (see redirect.go). Without
	// it, the redirect is only reported.
	FollowRedirects bool

	// RedirectCheck says on which ports the web request is made after a
	// TLS scan (see redirect.go): RedirectAuto (or empty), RedirectOn or
	// RedirectOff.
	RedirectCheck string

	// QUICCheck says whether to scan the QUIC (HTTP/3) service an HTTPS
	// server advertises (see http3.go): QUICCheckOn (or empty) or
	// QUICCheckOff.
	QUICCheck string

	// OpenVPNKey is the shared key of an OpenVPN server that uses tls-auth
	// or tls-crypt (the -openvpn-key option). Other targets ignore it.
	// Only the OpenVPN subject knows its type. Leave it nil, not a nil
	// pointer, where there is none.
	OpenVPNKey any

	// StopAtMySQL makes the scan stop, with ErrMySQLLeftAlone, if the server
	// greets as MySQL or MariaDB (see mysqlstop.go). The host scan sets it
	// for the ports it connects to, as one of them may be a proxy for a
	// database.
	StopAtMySQL bool

	// visited lists the servers ("host port") already scanned in a chain
	// of redirects. It is used only inside this package.
	visited []string

	// advertisedQUIC is set when the QUIC scan was asked for by a web
	// server's HTTP/3 advert (http3.go). Such a port is known to be QUIC,
	// so silence there is not followed by a DTLS check (see dtlsinstead.go).
	advertisedQUIC bool
}

// Scan scans one server. It returns an error only if the scan could not
// start at all (unknown host, nothing listening, and so on).
func Scan(options Options) (*netreport.Server, error) {
	started := time.Now()
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	if options.Policy == nil {
		options.Policy = policy.Default(list.All())
	}

	// Look the host up once, so every connection goes to the same machine
	// even if the name has several addresses.
	ip, err := lookUpHost(options.Host)
	if err != nil {
		return nil, err
	}
	address := net.JoinHostPort(ip, options.Port)

	report := &netreport.Server{
		Target:      netreport.Target{Host: options.Host, Port: scalar.ParsePort(options.Port), IPAddress: ip},
		ScanStarted: started.UTC(),
	}

	if options.StopAtMySQL {
		if err := stopAtMySQL(address, options.Timeout); err != nil {
			return nil, err
		}
	}
	if err := chooseProtocol(report, options, address); err != nil {
		return nil, err
	}
	err = runScan(report, options, address)
	if err == nil {
		err = retryOnLateGreeting(report, options, address)
	}
	if err != nil && guessedByProbePort(options) {
		err = scanWithoutGuess(report, options, address, err)
	}
	if err != nil {
		return nil, err
	}
	// A protocol that can use either (OpenVPN) has said which already.
	report.Target.Transport = report.Transport()
	report.Coverage = serverCoverage(report, options) // coverage.go
	// The redirect and QUIC scans, if any, were judged by their own Scan.
	report.Verdicts = options.Policy.JudgeServer(report)

	report.ScanDurationSeconds = time.Since(started).Round(time.Millisecond).Seconds()
	return report, nil
}

// chooseProtocol fills in the report's protocol, how it was chosen, and the
// service's name: from what the user asked for, or else by looking at the
// server (or its port number).
func chooseProtocol(report *netreport.Server, options Options, address string) error {
	// Which protocol?
	switch {
	case options.Protocol == ProtocolTLS || list.All().Scannable(options.Protocol) != nil || list.All().Carrier(options.Protocol) != nil:
		report.Protocol = options.Protocol
		report.ProtocolDetection = "chosen by user"
	case starttls.IsSupported(options.Protocol):
		report.Protocol = ProtocolTLS
		report.StartTLS = options.Protocol
		report.ProtocolDetection = "chosen by user"
	case (options.Protocol == ProtocolAuto || options.Protocol == "") && list.All().CarrierOnProbePort(options.Port) != nil:
		// A protocol that cannot be told from others by connecting
		// (OpenVPN) is tried first on its usual port.
		report.Protocol = list.All().CarrierOnProbePort(options.Port).Protocol()
		report.ProtocolDetection = "guessed from the port number; use -protocol NAME to override"
	case (options.Protocol == ProtocolAuto || options.Protocol == "") && list.All().ScannableOnUDPPort(options.Port) != nil:
		// A protocol that runs over UDP (IKE) cannot be detected by
		// connecting, so go by the port number.
		report.Protocol = list.All().ScannableOnUDPPort(options.Port).Protocol()
		report.ProtocolDetection = "guessed from the port number (" + strings.ToUpper(report.Protocol) + " uses UDP); use -protocol NAME to override"
	case options.Protocol == ProtocolAuto || options.Protocol == "":
		protocol, startTLS, how, err := detectProtocol(address, options.Port, options.Timeout)
		switch {
		case err != nil && list.All().CarrierOnFallbackPort(options.Port) != nil && errors.Is(err, errCannotConnect):
			// Nothing answers over TCP, and this is a port that a
			// protocol over UDP (DTLS) usually uses.
			protocol, startTLS = list.All().CarrierOnFallbackPort(options.Port).Protocol(), ""
			how = "guessed from the port number (nothing answers over TCP, and this is a usual " + strings.ToUpper(protocol) + " port); use -protocol NAME to override"
		case err != nil:
			return err
		}
		report.Protocol = protocol
		report.StartTLS = startTLS
		report.ProtocolDetection = how
	default:
		return fmt.Errorf("unknown protocol %q (use one of: %s)", options.Protocol, strings.Join(AllProtocols(), ", "))
	}

	nameService(report, options.Port)
	return nil
}

// nameService gives the report's protocol a readable name.
func nameService(report *netreport.Server, port string) {
	service, guessedFromPort := serviceLabel(report.Protocol, report.StartTLS, port)
	report.Service = service
	if guessedFromPort && !strings.Contains(report.ProtocolDetection, "port number") {
		report.ProtocolDetection += "; service name guessed from the port number"
	}
}

// guessedByProbePort says whether the protocol was taken from the port
// number alone, and another may be tried if it gets no answer. With a key
// for OpenVPN, the user means OpenVPN, so its failure is the answer.
func guessedByProbePort(options Options) bool {
	return (options.Protocol == ProtocolAuto || options.Protocol == "") &&
		list.All().CarrierOnProbePort(options.Port) != nil && options.OpenVPNKey == nil
}

// scanWithoutGuess detects the server as on any other port, after the
// protocol usual for this one (OpenVPN) got no answer: first is that
// failure.
func scanWithoutGuess(report *netreport.Server, options Options, address string, first error) error {
	tried := list.All().CarrierOnProbePort(options.Port).Protocol()
	const hint = "an OpenVPN server that uses tls-auth or tls-crypt answers only when given its key (-openvpn-key FILE)"

	protocol, startTLS, how, err := detectProtocol(address, options.Port, options.Timeout)
	if err != nil {
		return fmt.Errorf("%w. Nothing else was recognised either (%v). Note that %s", first, err, hint)
	}
	report.Protocol, report.StartTLS = protocol, startTLS
	report.ProtocolDetection = how + "; " + tried + " was tried first, as usual on this port, and got no answer"
	nameService(report, options.Port)
	if err := runScan(report, options, address); err != nil {
		return err
	}
	// A silent server is taken to be TLS. If it is not that either, a
	// report of nothing would hide what happened.
	if protocol == ProtocolTLS && startTLS == "" && !acceptedAnyVersion(report.TLS) {
		return fmt.Errorf("%w. It did not answer as a TLS server either. Note that %s", first, hint)
	}
	return nil
}

// runScan scans with the protocol chosen, puts its results in the report and
// classifies them with the policy.
func runScan(report *netreport.Server, options Options, address string) error {
	switch report.Protocol {
	case ProtocolTLS:
		s := &tlsscan.Scanner{
			Address:    address,
			Host:       options.Host,
			ServerName: options.ServerName,
			Timeout:    options.Timeout,
		}
		if report.StartTLS == starttls.MSSQL {
			// SQL Server: scan both ways of starting TLS.
			scanSQLServer(report, s, options.Policy)
			break
		}
		if report.StartTLS != "" {
			// XMPP needs a domain name: the -sni name, or else the host.
			domain := options.ServerName
			if domain == "" && net.ParseIP(options.Host) == nil {
				domain = options.Host
			}
			protocol := report.StartTLS
			s.Prepare = func(conn net.Conn) (net.Conn, error) {
				return starttls.Negotiate(conn, protocol, domain)
			}
		}
		report.TLS = s.Scan()
		// A plain TLS server may be a web server that sends visitors
		// elsewhere: check (see redirect.go).
		if report.StartTLS == "" && acceptedAnyVersion(report.TLS) {
			checkHTTPS(report, options, address)
			checkHTTP3(report, options)
		}
	default:
		target := subject.ScanTarget{Address: address, Port: options.Port, Host: options.Host, ServerName: options.ServerName,
			Timeout: options.Timeout, Chosen: options.Protocol == report.Protocol, Key: options.OpenVPNKey}
		// A protocol that is a subject scans itself.
		if scannable := list.All().Scannable(report.Protocol); scannable != nil {
			scannable.Scan(report, target)
		} else if carrier := list.All().Carrier(report.Protocol); carrier != nil {
			// A protocol that carries TLS (QUIC) fills in the TLS report.
			noAnswer, err := carrier.Scan(report, target)
			if err != nil {
				return err
			}
			if noAnswer && !options.advertisedQUIC {
				// Nothing spoke it: perhaps it is another carrier's
				// protocol (UDP 443 may be DTLS, not QUIC).
				for _, other := range list.All().Carriers {
					if other != carrier && other.Instead(report, target) {
						break
					}
				}
			}
		}
	}
	return nil
}

// acceptedAnyVersion says whether a TLS scan got as far as a handshake
// with at least one TLS version.
func acceptedAnyVersion(report *tlsreport.Report) bool {
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

// startTLSLabels names each STARTTLS-style service, saying how TLS is
// started. These are certain: the scanner really did that negotiation.
var startTLSLabels = map[string]string{
	starttls.SMTP:     "SMTP (STARTTLS)",
	starttls.IMAP:     "IMAP (STARTTLS)",
	starttls.POP3:     "POP3 (STARTTLS)",
	starttls.FTP:      "FTP (AUTH TLS)",
	starttls.LDAP:     "LDAP (StartTLS)",
	starttls.RDP:      "RDP (TLS)",
	starttls.Postgres: "PostgreSQL (TLS)",
	starttls.MySQL:    "MySQL/MariaDB (TLS)",
	starttls.MSSQL:    "SQL Server (TLS inside TDS)",
	starttls.XMPP:     "XMPP (STARTTLS)",

	starttls.XMPPServer: "XMPP server-to-server (STARTTLS)",
	starttls.NNTP:       "NNTP (STARTTLS)",
	starttls.Sieve:      "ManageSieve (STARTTLS)",
	starttls.IRC:        "IRC (STARTTLS)",
	starttls.LMTP:       "LMTP (STARTTLS)",
}

// implicitTLSPorts names the services usually found on well-known ports
// that use TLS from the very first byte. Nothing in TLS itself says what
// service is behind it, so these are only guesses from the port number.
var implicitTLSPorts = map[string]string{
	"443":   "HTTPS (TLS)",
	"465":   "SMTPS (TLS)",
	"636":   "LDAPS (TLS)",
	"853":   "DNS over TLS",
	"989":   "FTPS data (TLS)",
	"990":   "FTPS (TLS)",
	"993":   "IMAPS (TLS)",
	"995":   "POP3S (TLS)",
	"2484":  "Oracle Database TCPS (TLS)",
	"3269":  "LDAPS (TLS, Global Catalog)",
	"5061":  "SIP over TLS",
	"4460":  "NTS key exchange (secure time)",
	"5223":  "XMPP over TLS",
	"563":   "NNTPS (TLS)",
	"6697":  "IRC over TLS",
	"5671":  "AMQPS (TLS)",
	"6379":  "Redis (TLS)",
	"6380":  "Redis (TLS)",
	"6514":  "Syslog over TLS",
	"8883":  "MQTT over TLS",
	"27017": "MongoDB (TLS)",
	"10161": "SNMP over TLS",
	"10162": "SNMP traps over TLS",
	"5986":  "WinRM over HTTPS (TLS)",
	"8443":  "HTTPS (TLS)",
}

// serviceLabel gives a readable name for what was scanned. The second
// result is true if the name is only a guess from the port number.
func serviceLabel(protocol string, startTLS string, port string) (string, bool) {
	if scannable := list.All().Scannable(protocol); scannable != nil {
		return scannable.Service(port), false
	}
	if carrier := list.All().Carrier(protocol); carrier != nil {
		return carrier.Service(port)
	}
	if startTLS != "" {
		if label, found := startTLSLabels[startTLS]; found {
			return label, false
		}
		return strings.ToUpper(startTLS) + " (STARTTLS)", false
	}
	if label, found := implicitTLSPorts[port]; found {
		return label, true
	}
	return "TLS", false
}

// detectProtocol works out what the server speaks. It returns the
// protocol ("tls", "ssh", "oracle" or "pptp"), the STARTTLS protocol if one is needed (or
// ""), and a short explanation of how it decided, for the report.
//
// It connects and waits briefly to see whether the server speaks first:
//
//   - SSH servers send a banner starting "SSH-" (found through the
//     protocols that are subjects, which say how their greeting starts).
//   - Mail and FTP servers send a greeting: "* OK" for IMAP, "+OK" for POP3,
//     and a "220" line for SMTP and FTP (told apart by the words in it, and
//     LMTP by the words or by port 24). NNTP greets with "200" or "201",
//     ManageSieve with its quoted capabilities and IRC with a NOTICE.
//   - TLS, LDAP, RDP, PostgreSQL, XMPP, Oracle and PPTP servers say
//     nothing. For these we go by the port number: 389 is LDAP, 3389 is
//     RDP, 1521 is Oracle Net, 1723 is PPTP, and so on. Any other silent server is assumed to be plain
//     TLS.
func detectProtocol(address string, port string, timeout time.Duration) (string, string, string, error) {
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return "", "", "", fmt.Errorf("%w to %s: %w", errCannotConnect, address, err)
	}
	defer conn.Close()

	// Greetings arrive almost at once, so there is no need to wait the
	// full timeout. A server that greets later is found by
	// retryOnLateGreeting, if it then accepts no TLS handshake.
	if err := conn.SetReadDeadline(time.Now().Add(greetingWait(timeout))); err != nil {
		return "", "", "", err
	}

	// Read whatever the server sends first. An error here (usually the
	// wait running out) just means the server said nothing.
	buffer := make([]byte, 512)
	n, _ := conn.Read(buffer)
	return classifyGreeting(buffer[:n], port)
}

// silentDetection is how a server that sent nothing is described: it is
// taken to speak TLS first (see lateGreeting for when that is wrong).
const silentDetection = "detected automatically (the server waited for the client to speak first)"

// classifyGreeting works out what a server speaks from the first bytes it
// sent (none, for a silent one), as detectProtocol returns it.
func classifyGreeting(buffer []byte, port string) (string, string, string, error) {
	greeting := string(buffer)
	firstLine := strings.TrimRight(strings.SplitN(greeting, "\n", 2)[0], "\r")
	upper := strings.ToUpper(firstLine)

	fromGreeting := "detected automatically from the server's greeting"
	switch {
	case greeting == "":
		// A silent server: go by the port number.
		// Some VNC servers (x11vnc) wait before greeting, in case the client
		// is a web browser.
		if scannable := list.All().ScannableOnPort(port); scannable != nil {
			return scannable.Protocol(), "", "guessed from the port number; use -protocol NAME to override", nil
		}
		if hint, found := portHints[port]; found {
			return ProtocolTLS, hint, "guessed from the port number; use -protocol NAME to override", nil
		}
		return ProtocolTLS, "", silentDetection, nil
	case strings.HasPrefix(greeting, sshreport.RefusalGreeting):
		return "", "", "", fmt.Errorf("the SSH server refused the connection (%q). %s", firstLine, sshreport.RefusalAdvice)
	case strings.HasPrefix(greeting, "\x15\x03"):
		// A TLS "alert" (a refusal) sent before we said anything: a TLS
		// server that cannot work, such as Net-SNMP with no usable version.
		return ProtocolTLS, "", "detected automatically (the server sent a TLS alert as soon as it was connected to)", nil
	case list.All().ScannableByGreeting(greeting) != nil:
		return list.All().ScannableByGreeting(greeting).Protocol(), "", fromGreeting, nil
	case isMySQL(buffer):
		return ProtocolTLS, starttls.MySQL, mysqlDetection(buffer), nil
	case strings.HasPrefix(greeting, "* OK"):
		return ProtocolTLS, starttls.IMAP, fromGreeting, nil
	case strings.HasPrefix(greeting, "+OK"):
		return ProtocolTLS, starttls.POP3, fromGreeting, nil
	case strings.HasPrefix(greeting, "220") && strings.Contains(upper, "SMTP"):
		return ProtocolTLS, starttls.SMTP, fromGreeting, nil
	case strings.HasPrefix(greeting, "220") && strings.Contains(upper, "FTP"):
		return ProtocolTLS, starttls.FTP, fromGreeting, nil
	case strings.HasPrefix(greeting, "220") && (strings.Contains(upper, "LMTP") || port == lmtpPort):
		return ProtocolTLS, starttls.LMTP, fromGreeting, nil
	case strings.HasPrefix(greeting, "220"):
		return "", "", "", fmt.Errorf("the server greeted with %q, which could be SMTP, LMTP or FTP: choose with -protocol smtp, -protocol lmtp or -protocol ftp", firstLine)
	case strings.HasPrefix(greeting, "200 ") || strings.HasPrefix(greeting, "201 "):
		return ProtocolTLS, starttls.NNTP, fromGreeting, nil
	case strings.HasPrefix(greeting, "\"") && strings.Contains(upper, "\"SIEVE\"") || strings.HasPrefix(upper, "\"IMPLEMENTATION\""):
		return ProtocolTLS, starttls.Sieve, fromGreeting, nil
	case strings.HasPrefix(upper, "NOTICE ") || (strings.HasPrefix(greeting, ":") && strings.Contains(upper, " NOTICE ")):
		return ProtocolTLS, starttls.IRC, fromGreeting, nil
	}
	return "", "", "", fmt.Errorf("the server sent an unrecognised plain-text greeting %q: choose the protocol with -protocol NAME (such as smtp)", firstLine)
}

// isMySQL says whether a greeting is from MySQL or MariaDB.
func isMySQL(greeting []byte) bool {
	found, _ := starttls.LooksLikeMySQL(greeting)
	return found
}

// mysqlDetection explains a MySQL/MariaDB detection, including the server
// version the greeting announced (MariaDB puts "MariaDB" in it).
func mysqlDetection(greeting []byte) string {
	_, version := starttls.LooksLikeMySQL(greeting)
	if version == "" {
		return "detected automatically from the server's greeting (a MySQL/MariaDB error message)"
	}
	return fmt.Sprintf("detected automatically from the server's greeting (server version %q)", version)
}

// lookUpHost turns a host name into an IP address. IP addresses are
// returned unchanged. If a name has several addresses we use the first.
func lookUpHost(host string) (string, error) {
	if net.ParseIP(host) != nil {
		return host, nil
	}
	addresses, err := net.LookupHost(host)
	if err != nil {
		return "", fmt.Errorf("cannot find host %q: %w", host, err)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("host %q has no addresses", host)
	}
	return addresses[0], nil
}

// Judge judges a server's report with a policy, and keeps the verdicts
// with it (report.Verdicts), and those of a redirect or QUIC scan with
// theirs. A scan judges its report when it is done; this is for reports
// read back from a results file (clavesight -check-policy).
func Judge(report *netreport.Server, pol *policy.Policy) {
	report.Verdicts = pol.JudgeServer(report)
	if report.RedirectScan != nil {
		Judge(report.RedirectScan, pol)
	}
	if report.QUICScan != nil {
		Judge(report.QUICScan, pol)
	}
}

// lateGreetingWait is the longest to wait for a greeting that comes late.
const lateGreetingWait = 30 * time.Second

// retryOnLateGreeting is for a server that was taken to speak TLS because it
// said nothing for two seconds, and then accepted no TLS handshake. Some
// servers that speak first are slow to do it: a mail server may look up the
// client's address before it greets, which takes many seconds. The server is
// connected to again and given longer. If it greets, the greeting says what
// it speaks, and it is scanned as that. A server that is still silent is left
// as it was. A TLS server is never waited on this long, only one that has
// failed.
func retryOnLateGreeting(report *netreport.Server, options Options, address string) error {
	if report.ProtocolDetection != silentDetection || report.Protocol != ProtocolTLS ||
		report.StartTLS != "" || report.TLS == nil || acceptedAnyVersion(report.TLS) ||
		report.TLS.AnsweredWithAlert || // it speaks TLS, and refused
		slices.Contains(report.TLS.Problems, tlsscan.PlainHTTPProblem) { // a web server does not greet
		return nil
	}
	// The TLS probes may have been answered with the greeting already.
	buffer, waited := report.TLS.PlainTextStart, time.Duration(0)
	if len(buffer) == 0 {
		buffer, waited = waitForGreeting(address, options.Timeout)
	}
	if len(buffer) == 0 || buffer[0] == 0x15 || buffer[0] == 0x16 { // nothing, or TLS
		return nil
	}
	protocol, startTLS, how, err := classifyGreeting(buffer, options.Port)
	if err != nil {
		return fmt.Errorf("the server was silent at first, then sent a greeting that is not recognised: %w", err)
	}
	report.Protocol, report.StartTLS, report.TLS = protocol, startTLS, nil
	late := "which came late"
	if waited > 0 {
		late = fmt.Sprintf("which came %s after connecting", waited.Round(time.Second))
	}
	report.ProtocolDetection = fmt.Sprintf("%s, %s (the server was first taken to speak TLS, as it was silent at first)", how, late)
	nameService(report, options.Port)
	return runScan(report, options, address)
}

// waitForGreeting connects and waits up to lateGreetingWait for the server
// to speak first, returning what it sent and how long that took.
func waitForGreeting(address string, timeout time.Duration) ([]byte, time.Duration) {
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return nil, 0
	}
	defer conn.Close()
	started := time.Now()
	if conn.SetReadDeadline(started.Add(lateGreetingWait)) != nil {
		return nil, 0
	}
	buffer := make([]byte, 512)
	n, _ := conn.Read(buffer)
	return buffer[:n], time.Since(started)
}
