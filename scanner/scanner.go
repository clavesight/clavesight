// Package scanner is the front door of clavesight. It looks up the target,
// works out which protocol the server speaks, runs the right scanner, and
// wraps the result in one report.
//
// The protocol scanners live in their own packages, all in the protocols
// folder:
//
//	tlsscan    - TLS (HTTPS and other TLS services)
//	sshscan    - SSH
//	ikescan    - IKE (IPsec VPNs), over UDP
//	oraclescan - Oracle Database's plain (non-TLS) Oracle Net port; Oracle's
//	             TLS port (TCPS) is scanned by tlsscan
//	pptpscan   - PPTP VPN servers (no public-key cryptography; detected
//	             so they can be replaced)
//	starttls   - the plain-text start of services that switch to TLS on
//	             request (mail, LDAP, RDP and so on); tlsscan does the rest
//
// To add another protocol later, write a new package in the protocols
// folder with a Scanner and a Report like those, add a field for it to
// Report below, and add a case to Scan.
package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/protocols/dtlsscan"
	"github.com/clavesight/clavesight/protocols/httpcheck"
	"github.com/clavesight/clavesight/protocols/ikescan"
	"github.com/clavesight/clavesight/protocols/openvpn"
	"github.com/clavesight/clavesight/protocols/oraclescan"
	"github.com/clavesight/clavesight/protocols/pptpscan"
	"github.com/clavesight/clavesight/protocols/quicscan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/starttls"
	"github.com/clavesight/clavesight/protocols/tlsscan"
	"github.com/clavesight/clavesight/protocols/vncscan"
)

// Protocol names, as used on the command line and in the report. The
// STARTTLS protocols (smtp, ldap, rdp and so on) are listed in the starttls
// package and can be used here too.
const (
	ProtocolAuto = "auto"
	ProtocolTLS  = "tls"
	ProtocolSSH  = "ssh"
	ProtocolIKE  = "ike"
	// ProtocolOracle is Oracle Database's plain Oracle Net port, which does
	// not use TLS (see the oraclescan package).
	ProtocolOracle = "oracle"
	// ProtocolPPTP is the PPTP VPN protocol (see the pptpscan package).
	ProtocolPPTP = "pptp"

	// ProtocolVNC is VNC remote desktop, which may switch to TLS.
	ProtocolVNC = "vnc"
	// ProtocolQUIC is TLS 1.3 inside QUIC, over UDP (HTTP/3 and others).
	ProtocolQUIC = "quic"

	// ProtocolDTLS is TLS over UDP (CoAP, some VPN data channels).
	ProtocolDTLS = "dtls"
	// ProtocolOpenVPN is TLS inside OpenVPN's control channel (openvpn.go).
	ProtocolOpenVPN = "openvpn"
)

// AllProtocols lists every value Options.Protocol accepts, for help text.
func AllProtocols() []string {
	return append([]string{ProtocolAuto, ProtocolTLS, ProtocolSSH, ProtocolIKE, ProtocolOracle, ProtocolPPTP, ProtocolOpenVPN, ProtocolQUIC, ProtocolDTLS, ProtocolVNC}, starttls.Protocols...)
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

// dtlsPorts are the UDP ports usually used by DTLS services. In auto mode, a
// port here that does not answer over TCP is scanned as DTLS, and dtlsLabels
// names what is usually there.
var dtlsPorts = map[string]bool{"5684": true, "5683": true, "2083": true, "10161": true}

var dtlsLabels = map[string]string{
	"5684":  "CoAP over DTLS",
	"5683":  "CoAP over DTLS",
	"2083":  "RADIUS over DTLS",
	"10161": "SNMP over DTLS",
}

// oraclePorts are the usual ports of Oracle Database's plain Oracle Net
// listener. A silent server on one of them is checked as Oracle Net rather
// than TLS. (Oracle's TLS listener, TCPS, uses other ports such as 2484.)
var oraclePorts = map[string]bool{
	"1521": true,
}

// vncPorts are the usual VNC ports (5900 plus the display number).
var vncPorts = map[string]bool{"5900": true, "5901": true, "5902": true, "5903": true, "5904": true,
	"5905": true, "5906": true, "5907": true, "5908": true, "5909": true}

// lmtpPort is where Dovecot's LMTP service usually listens. Its greeting
// ("220 host Dovecot ready.") does not say LMTP, so the port decides.
const lmtpPort = "24"

// pptpPort is the port of PPTP VPN servers. A silent server on it is
// checked as PPTP rather than TLS.
const pptpPort = "1723"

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

	// OpenVPNKey is the shared key of an OpenVPN server that uses tls-auth
	// or tls-crypt (the -openvpn-key option). Other targets ignore it.
	OpenVPNKey *openvpn.Key

	// visited lists the servers ("host port") already scanned in a chain
	// of redirects. It is used only inside this package.
	visited []string
}

// Report is the complete result of scanning one server. Normally exactly
// one of TLS, SSH, IKE, Oracle and PPTP is filled in, depending on
// Protocol. StartTLS
// names the plain-text protocol used before TLS, if any. Service is a
// human-readable name for what was scanned, such as "LDAPS (TLS)" or
// "SMTP (STARTTLS)".
//
// SQL Server is the exception: it has two ways to start TLS, and both are
// scanned (see scanSQLServer). TLS holds the result of the usual way
// (TDS 7.x, where TLS travels inside SQL Server's own packets) and
// TLSStrict the result of "strict" encryption (TDS 8.0, where TLS starts
// at the first byte, as with HTTPS). A way the server refused is left
// out (nil), and the other report has a note saying so.
//
// For plain TLS servers, HTTPS is the result of one ordinary web request
// (see redirect.go): whether the server is a web server, and whether it
// sends visitors to another server. RedirectScan is the full report on
// that other server, if it was scanned (Options.FollowRedirects). The
// request is made only on usual web ports unless Options.RedirectCheck
// says otherwise; HTTPSNote says when it was left out for that reason.
type Report struct {
	Target              Target             `json:"target"`
	Protocol            string             `json:"protocol"`
	StartTLS            string             `json:"starttls,omitempty"`
	Service             string             `json:"service"`
	ProtocolDetection   string             `json:"protocol_detection"`
	ScanStarted         time.Time          `json:"scan_started"`
	ScanDurationSeconds float64            `json:"scan_duration_seconds"`
	TLS                 *tlsscan.Report    `json:"tls,omitempty"`
	VNC                 *vncscan.Report    `json:"vnc,omitempty"`
	TLSStrict           *tlsscan.Report    `json:"tls_strict,omitempty"`
	SSH                 *sshscan.Report    `json:"ssh,omitempty"`
	IKE                 *ikescan.Report    `json:"ike,omitempty"`
	Oracle              *oraclescan.Report `json:"oracle,omitempty"`
	PPTP                *pptpscan.Report   `json:"pptp,omitempty"`
	HTTPS               *httpcheck.Report  `json:"https_check,omitempty"`
	HTTPSNote           string             `json:"https_check_note,omitempty"`
	RedirectScan        *Report            `json:"redirect_scan,omitempty"`
	Policy              *PolicyInfo        `json:"policy"`
}

// PolicyInfo says which security policy classified the results.
type PolicyInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source"`
}

// Target says what was scanned.
type Target struct {
	Host      string `json:"host"`
	Port      string `json:"port"`
	IPAddress string `json:"ip_address"`
}

// Scan scans one server. It returns an error only if the scan could not
// start at all (unknown host, nothing listening, and so on).
func Scan(options Options) (*Report, error) {
	started := time.Now()
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	if options.Policy == nil {
		options.Policy = policy.Default()
	}

	// Look the host up once, so every connection goes to the same machine
	// even if the name has several addresses.
	ip, err := lookUpHost(options.Host)
	if err != nil {
		return nil, err
	}
	address := net.JoinHostPort(ip, options.Port)

	report := &Report{
		Target:      Target{Host: options.Host, Port: options.Port, IPAddress: ip},
		ScanStarted: started.UTC(),
		Policy: &PolicyInfo{
			Name:        options.Policy.Name,
			Version:     options.Policy.Version,
			Description: options.Policy.Description,
			Source:      options.Policy.Source,
		},
	}

	// OpenVPN is TLS inside its own packets, over UDP or TCP (openvpn.go).
	auto := options.Protocol == ProtocolAuto || options.Protocol == ""
	if options.Protocol == ProtocolOpenVPN || (auto && options.Port == openVPNPort) {
		if err := scanOpenVPN(report, options, address); err != nil {
			return nil, err
		}
		report.ScanDurationSeconds = time.Since(started).Round(time.Millisecond).Seconds()
		return report, nil
	}

	// Which protocol?
	switch {
	case options.Protocol == ProtocolTLS || options.Protocol == ProtocolSSH || options.Protocol == ProtocolIKE || options.Protocol == ProtocolOracle || options.Protocol == ProtocolPPTP || options.Protocol == ProtocolQUIC || options.Protocol == ProtocolDTLS || options.Protocol == ProtocolVNC:
		report.Protocol = options.Protocol
		report.ProtocolDetection = "chosen by user"
	case starttls.IsSupported(options.Protocol):
		report.Protocol = ProtocolTLS
		report.StartTLS = options.Protocol
		report.ProtocolDetection = "chosen by user"
	case (options.Protocol == ProtocolAuto || options.Protocol == "") && (options.Port == "500" || options.Port == "4500"):
		// IKE runs over UDP, which cannot be detected by connecting, so
		// go by the port number.
		report.Protocol = ProtocolIKE
		report.ProtocolDetection = "guessed from the port number (IKE uses UDP); use -protocol to override"
	case options.Protocol == ProtocolAuto || options.Protocol == "":
		protocol, startTLS, how, err := detectProtocol(address, options.Port, options.Timeout)
		switch {
		case err != nil && dtlsPorts[options.Port] && strings.HasPrefix(err.Error(), "cannot connect to"):
			// Nothing answers over TCP, and this is a port DTLS services
			// use over UDP.
			protocol, startTLS = ProtocolDTLS, ""
			how = "guessed from the port number (nothing answers over TCP, and this is a usual DTLS port); use -protocol to override"
		case err != nil:
			return nil, err
		}
		report.Protocol = protocol
		report.StartTLS = startTLS
		report.ProtocolDetection = how
	default:
		return nil, fmt.Errorf("unknown protocol %q (use one of: %s)", options.Protocol, strings.Join(AllProtocols(), ", "))
	}

	// Give it a readable name.
	service, guessedFromPort := serviceLabel(report.Protocol, report.StartTLS, options.Port)
	report.Service = service
	if guessedFromPort && !strings.Contains(report.ProtocolDetection, "port number") {
		report.ProtocolDetection += "; service name guessed from the port number"
	}

	// Run the scan.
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
		options.Policy.ApplyTLS(report.TLS)
		// A plain TLS server may be a web server that sends visitors
		// elsewhere: check (see redirect.go).
		if report.StartTLS == "" && acceptedAnyVersion(report.TLS) {
			checkHTTPS(report, options, address)
		}
	case ProtocolSSH:
		s := &sshscan.Scanner{Address: address, Timeout: options.Timeout}
		report.SSH = s.Scan()
		options.Policy.ApplySSH(report.SSH)
	case ProtocolVNC:
		s := &vncscan.Scanner{Address: address, Host: options.Host, ServerName: options.ServerName, Timeout: options.Timeout}
		report.VNC, report.TLS = s.Scan()
		options.Policy.ApplyVNC(report.VNC)
		if report.TLS != nil {
			options.Policy.ApplyTLS(report.TLS)
		}
	case ProtocolDTLS:
		s := &dtlsscan.Scanner{Address: address, Host: options.Host, ServerName: options.ServerName, Timeout: options.Timeout}
		report.TLS = s.Scan()
		options.Policy.ApplyTLS(report.TLS)
	case ProtocolQUIC:
		s := &quicscan.Scanner{Address: address, Host: options.Host, ServerName: options.ServerName, Timeout: options.Timeout}
		report.TLS = s.Scan()
		options.Policy.ApplyTLS(report.TLS)
		// Say what actually answered, rather than guessing from the port.
		names := []string{}
		for _, application := range s.Applications {
			names = append(names, quicLabels[application])
		}
		if len(names) > 0 {
			report.Service = strings.Join(names, " and ")
		}
	case ProtocolIKE:
		s := &ikescan.Scanner{
			Address:      address,
			Timeout:      options.Timeout,
			NATTraversal: options.Port == "4500",
		}
		report.IKE = s.Scan()
		options.Policy.ApplyIKE(report.IKE)
	case ProtocolOracle:
		s := &oraclescan.Scanner{Address: address, Timeout: options.Timeout}
		report.Oracle = s.Scan()
		options.Policy.ApplyOracle(report.Oracle)
	case ProtocolPPTP:
		s := &pptpscan.Scanner{Address: address, Timeout: options.Timeout}
		report.PPTP = s.Scan()
		options.Policy.ApplyPPTP(report.PPTP)
	}

	report.ScanDurationSeconds = time.Since(started).Round(time.Millisecond).Seconds()
	return report, nil
}

// scanSQLServer scans a SQL Server both ways it can start TLS:
//
//   - TDS 7.x, the usual way: the client and server first exchange
//     PRELOGIN messages, and then the TLS handshake travels inside SQL
//     Server's own packets (see protocols/starttls/mssql.go). This way only reaches
//     TLS 1.2, even on servers that allow TLS 1.3.
//   - TDS 8.0, "strict" encryption (SQL Server 2022 and later): TLS starts
//     at the very first byte, exactly like HTTPS, and TLS 1.3 is possible.
//     SQL Server 2022 on Linux does not offer this; SQL Server 2025 does.
//
// A server may accept either way, or both (and one set to "force strict
// encryption" accepts only TDS 8.0), and the two can reach different TLS
// versions and algorithms. So each way gets its own full scan: TDS 7.x
// goes in report.TLS and TDS 8.0 in report.TLSStrict.
//
// If the server refuses one way completely, that report is left out and
// the other report gets a note saying so. If it refuses both, the TDS 7.x
// report is kept, so its problems explain what went wrong.
//
// template holds the settings shared by both scans (address, names and
// timeout).
func scanSQLServer(report *Report, template *tlsscan.Scanner, pol *policy.Policy) {
	// TDS 7.x: TLS inside SQL Server's packets.
	tds7 := *template
	tds7.Prepare = func(conn net.Conn) (net.Conn, error) {
		return starttls.Negotiate(conn, starttls.MSSQL, "")
	}
	tds7Report := tds7.Scan()
	pol.ApplyTLS(tds7Report)

	// TDS 8.0: plain TLS from the first byte, so nothing to prepare.
	strict := *template
	strict.Prepare = nil
	strictReport := strict.Scan()
	pol.ApplyTLS(strictReport)

	tds7Works := acceptedAnyVersion(tds7Report)
	strictWorks := acceptedAnyVersion(strictReport)

	switch {
	case tds7Works && strictWorks:
		report.TLS = tds7Report
		report.TLSStrict = strictReport
		report.Service = "SQL Server (TLS inside TDS 7.x, and strict TDS 8.0)"
	case tds7Works:
		report.TLS = tds7Report
		report.Service = "SQL Server (TLS inside TDS 7.x)"
		tds7Report.Notes = append(tds7Report.Notes,
			"Strict encryption (TDS 8.0, where TLS starts at the first byte) was also tried, "+
				"but the server did not accept a TLS handshake that way"+firstProblem(strictReport)+".")
	case strictWorks:
		report.TLSStrict = strictReport
		report.Service = "SQL Server (strict TDS 8.0 only)"
		strictReport.Notes = append(strictReport.Notes,
			"The usual way (TDS 7.x, with TLS inside SQL Server's packets) was also tried, "+
				"but the server did not accept it"+firstProblem(tds7Report)+". "+
				"The server is probably set to force strict encryption.")
	default:
		report.TLS = tds7Report
		tds7Report.Notes = append(tds7Report.Notes,
			"Strict encryption (TDS 8.0, where TLS starts at the first byte) was also tried, "+
				"and the server did not accept that either.")
	}
}

// acceptedAnyVersion says whether a TLS scan got as far as a handshake
// with at least one TLS version.
func acceptedAnyVersion(report *tlsscan.Report) bool {
	for _, version := range report.ProtocolVersions {
		if version.Supported {
			return true
		}
	}
	return false
}

// firstProblem returns the first useful problem in a report as
// " (problem)", or "" if there is none, to explain a refusal in a note.
// The general "did not accept any TLS handshake ... choose -protocol"
// problem is skipped: the note already says that, and the advice does not
// apply here.
func firstProblem(report *tlsscan.Report) string {
	for _, problem := range report.Problems {
		if strings.HasPrefix(problem, "the server did not accept any TLS handshake") {
			continue
		}
		return " (" + problem + ")"
	}
	return ""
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

// quicLabels names the protocols a server can speak inside QUIC.
var quicLabels = map[string]string{
	"h3":  "QUIC (HTTP/3)",
	"doq": "DNS over QUIC",
	"smb": "SMB over QUIC (Windows file sharing)",
}

// serviceLabel gives a readable name for what was scanned. The second
// result is true if the name is only a guess from the port number.
func serviceLabel(protocol string, startTLS string, port string) (string, bool) {
	if protocol == ProtocolSSH {
		return "SSH", false
	}
	if protocol == ProtocolVNC {
		return "VNC remote desktop", false
	}
	if protocol == ProtocolPPTP {
		return "PPTP VPN", false
	}
	if protocol == ProtocolOracle {
		return "Oracle Database (Oracle Net, no TLS)", false
	}
	if protocol == ProtocolQUIC {
		return "QUIC", false // named after the handshake: see quicLabels
	}
	if protocol == ProtocolDTLS {
		if label, found := dtlsLabels[port]; found {
			return label, true
		}
		return "DTLS (TLS over UDP)", false
	}
	if protocol == ProtocolIKE {
		if port == "4500" {
			return "IKE / IPsec VPN with NAT traversal (UDP)", false
		}
		return "IKE / IPsec VPN (UDP)", false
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
//   - SSH servers send a banner starting "SSH-".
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
		return "", "", "", fmt.Errorf("cannot connect to %s: %w", address, err)
	}
	defer conn.Close()

	// Greetings arrive almost at once, so there is no need to wait the
	// full timeout. Two seconds is plenty even for a slow server.
	wait := 2 * time.Second
	if timeout < wait {
		wait = timeout
	}
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return "", "", "", err
	}

	// Read whatever the server sends first. An error here (usually the
	// wait running out) just means the server said nothing.
	buffer := make([]byte, 512)
	n, _ := conn.Read(buffer)
	greeting := string(buffer[:n])
	firstLine := strings.TrimRight(strings.SplitN(greeting, "\n", 2)[0], "\r")
	upper := strings.ToUpper(firstLine)

	fromGreeting := "detected automatically from the server's greeting"
	switch {
	case greeting == "":
		// A silent server: go by the port number.
		if oraclePorts[port] {
			return ProtocolOracle, "", "guessed from the port number; use -protocol to override", nil
		}
		// Some VNC servers (x11vnc) wait before greeting, in case the client
		// is a web browser.
		if vncPorts[port] {
			return ProtocolVNC, "", "guessed from the port number; use -protocol to override", nil
		}
		if port == pptpPort {
			return ProtocolPPTP, "", "guessed from the port number; use -protocol to override", nil
		}
		if hint, found := portHints[port]; found {
			return ProtocolTLS, hint, "guessed from the port number; use -protocol to override", nil
		}
		return ProtocolTLS, "", "detected automatically (the server waited for the client to speak first)", nil
	case strings.HasPrefix(greeting, "\x15\x03"):
		// A TLS "alert" (a refusal) sent before we said anything: a TLS
		// server that cannot work, such as Net-SNMP with no usable version.
		return ProtocolTLS, "", "detected automatically (the server sent a TLS alert as soon as it was connected to)", nil
	case strings.HasPrefix(greeting, "RFB "):
		return ProtocolVNC, "", fromGreeting, nil
	case strings.HasPrefix(greeting, "SSH-"):
		return ProtocolSSH, "", fromGreeting, nil
	case isMySQL(buffer[:n]):
		return ProtocolTLS, starttls.MySQL, mysqlDetection(buffer[:n]), nil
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
	return "", "", "", fmt.Errorf("the server sent an unrecognised plain-text greeting %q: choose the protocol with -protocol", firstLine)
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

// Reclassify classifies a report again with a policy, as when the report
// was made. It is used on reports read back from a results file, to see
// which rules of a policy they would use (clavesight -check-policy); the
// report is changed, so pass a copy that is not kept.
func Reclassify(report *Report, pol *policy.Policy) {
	if report.TLS != nil {
		pol.ApplyTLS(report.TLS)
	}
	if report.TLSStrict != nil {
		pol.ApplyTLS(report.TLSStrict)
	}
	if report.SSH != nil {
		pol.ApplySSH(report.SSH)
	}
	if report.VNC != nil {
		pol.ApplyVNC(report.VNC)
	}
	if report.IKE != nil {
		pol.ApplyIKE(report.IKE)
	}
	if report.Oracle != nil {
		pol.ApplyOracle(report.Oracle)
	}
	if report.PPTP != nil {
		pol.ApplyPPTP(report.PPTP)
	}
	if report.RedirectScan != nil {
		Reclassify(report.RedirectScan, pol)
	}
}
