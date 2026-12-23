package starttls

import (
	"bufio"
	"net"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// Protocol names, as used on the command line and in the report.
const (
	SMTP     = "smtp"
	IMAP     = "imap"
	POP3     = "pop3"
	FTP      = "ftp"
	LDAP     = "ldap"
	RDP      = "rdp"
	Postgres = "postgres"
	XMPP     = "xmpp"
	// XMPPServer is XMPP between servers (port 5269), not clients.
	XMPPServer = "xmpp-server"
	NNTP       = "nntp"
	Sieve      = "managesieve"
	IRC        = "irc"
	LMTP       = "lmtp"
	MySQL      = "mysql"                 // also MariaDB
	MSSQL      = netreport.StartTLSMSSQL // Microsoft SQL Server
)

// Protocol is all there is to know of one protocol. To add another, write its
// conversation in a file of its own and give it a row in the table below:
// scanning, listening, the host scan and the help text all go by the table.
type Protocol struct {
	Name string // as above

	// Service is what a report calls such a service, saying how TLS starts.
	Service string

	// Ports are the ports it is usually found on.
	Ports []int

	// ByPort is true if a server that says nothing, on one of those ports, is
	// taken to speak it. For the others silence means TLS from the first
	// byte.
	ByPort bool

	// Greets recognises what a server of this protocol sends first. nil if it
	// waits for the client.
	Greets func(Greeting) bool

	// negotiate is the client's part, up to where TLS starts. domain is for
	// XMPP, which must name the domain it is connecting to.
	negotiate func(conn net.Conn, reader *bufio.Reader, domain string) error

	// accept is the server's part, for listening mode. nil if clavesight
	// cannot play it: nothing in listening mode has needed that yet.
	accept func(conn net.Conn, reader *bufio.Reader, a *Accepted) error

	// insidePackets is set for SQL Server, whose TLS handshake travels
	// inside its own packets (mssql.go).
	insidePackets bool
}

// protocols is the table, in the order the help text lists them.
var protocols = []Protocol{
	{Name: SMTP, Service: "SMTP (STARTTLS)", Ports: []int{25, 587},
		Greets:    func(g Greeting) bool { return g.by220() == SMTP },
		negotiate: plain(negotiateSMTP), accept: acceptSMTP},
	{Name: IMAP, Service: "IMAP (STARTTLS)", Ports: []int{143},
		Greets:    func(g Greeting) bool { return g.starts("* OK") },
		negotiate: plain(negotiateIMAP), accept: acceptIMAP},
	{Name: POP3, Service: "POP3 (STARTTLS)", Ports: []int{110},
		Greets:    func(g Greeting) bool { return g.starts("+OK") },
		negotiate: plain(negotiatePOP3), accept: acceptPOP3},
	{Name: FTP, Service: "FTP (AUTH TLS)", Ports: []int{21},
		Greets:    func(g Greeting) bool { return g.by220() == FTP },
		negotiate: plain(negotiateFTP), accept: acceptFTP},
	// 3268 is Active Directory's Global Catalog.
	{Name: LDAP, Service: "LDAP (StartTLS)", Ports: []int{389, 3268}, ByPort: true,
		negotiate: plain(negotiateLDAP), accept: acceptLDAP},
	{Name: RDP, Service: "RDP (TLS)", Ports: []int{3389}, ByPort: true,
		negotiate: plain(negotiateRDP), accept: acceptRDP},
	{Name: Postgres, Service: "PostgreSQL (TLS)", Ports: []int{5432}, ByPort: true,
		negotiate: plain(negotiatePostgres), accept: acceptPostgres},
	// Normally recognised by its greeting.
	{Name: MySQL, Service: "MySQL/MariaDB (TLS)", Ports: []int{3306}, ByPort: true,
		Greets:    func(g Greeting) bool { found, _ := LooksLikeMySQL([]byte(g.Text)); return found },
		negotiate: plain(negotiateMySQL), accept: acceptMySQL},
	{Name: MSSQL, Service: "SQL Server (TLS inside TDS)", Ports: []int{1433}, ByPort: true, insidePackets: true,
		negotiate: plain(negotiateMSSQL), accept: acceptMSSQL},
	{Name: XMPP, Service: "XMPP (STARTTLS)", Ports: []int{5222}, ByPort: true,
		negotiate: func(conn net.Conn, reader *bufio.Reader, domain string) error {
			return negotiateXMPP(conn, reader, domain, false)
		}, accept: acceptXMPP},
	{Name: XMPPServer, Service: "XMPP server-to-server (STARTTLS)", Ports: []int{5269}, ByPort: true,
		negotiate: func(conn net.Conn, reader *bufio.Reader, domain string) error {
			return negotiateXMPP(conn, reader, domain, true)
		}},
	{Name: NNTP, Service: "NNTP (STARTTLS)", Ports: []int{119},
		Greets:    func(g Greeting) bool { return g.starts("200 ") || g.starts("201 ") },
		negotiate: plain(negotiateNNTP)},
	{Name: Sieve, Service: "ManageSieve (STARTTLS)", Ports: []int{4190},
		Greets: func(g Greeting) bool {
			return g.starts(`"`) && g.has(`"SIEVE"`) || strings.HasPrefix(g.line(), `"IMPLEMENTATION"`)
		},
		negotiate: plain(negotiateSieve)},
	// Some servers wait for the client, but most greet with a NOTICE.
	{Name: IRC, Service: "IRC (STARTTLS)", Ports: []int{6667}, ByPort: true,
		Greets: func(g Greeting) bool {
			return strings.HasPrefix(g.line(), "NOTICE ") || g.starts(":") && g.has(" NOTICE ")
		},
		negotiate: plain(negotiateIRC)},
	{Name: LMTP, Service: "LMTP (STARTTLS)", Ports: []int{24},
		Greets:    func(g Greeting) bool { return g.by220() == LMTP },
		negotiate: plain(negotiateLMTP)},
}

// plain is a negotiation that needs no domain name.
func plain(negotiate func(net.Conn, *bufio.Reader) error) func(net.Conn, *bufio.Reader, string) error {
	return func(conn net.Conn, reader *bufio.Reader, _ string) error { return negotiate(conn, reader) }
}

// Protocols lists them all.
func Protocols() []Protocol { return slices.Clone(protocols) }

// Named gives the protocol with this name.
func Named(name string) (Protocol, bool) {
	for _, p := range protocols {
		if p.Name == name {
			return p, true
		}
	}
	return Protocol{}, false
}

// IsSupported says whether there is a protocol with this name.
func IsSupported(name string) bool {
	_, found := Named(name)
	return found
}

// CanAccept says whether Accept can play the server's part, for listening
// mode.
func (p Protocol) CanAccept() bool { return p.accept != nil }

// OnPort gives the protocol usually found on a port.
func OnPort(port int) (Protocol, bool) {
	for _, p := range protocols {
		if slices.Contains(p.Ports, port) {
			return p, true
		}
	}
	return Protocol{}, false
}

// Greeting is what a server sent first.
type Greeting struct {
	Text string
	Port string // the port it was sent from
}

// ByGreeting gives the protocol a greeting is of.
func ByGreeting(greeting Greeting) (Protocol, bool) {
	for _, p := range protocols {
		if p.Greets != nil && p.Greets(greeting) {
			return p, true
		}
	}
	return Protocol{}, false
}

// by220 tells apart the protocols that greet with "220": SMTP, FTP and LMTP,
// or "" if nothing says which.
//
// The first line usually names the protocol. Where it does not, the port
// decides: Dovecot's LMTP service says only "220 host Dovecot ready.", and an
// FTP server may start with the owner's welcome message. On another port the
// rest of the greeting may still say, as such a message comes first.
func (g Greeting) by220() string {
	if !g.starts("220") {
		return ""
	}
	named := func(text string) string {
		for _, name := range []string{"SMTP", "FTP", "LMTP"} {
			if strings.Contains(strings.ToUpper(text), name) {
				return strings.ToLower(name)
			}
		}
		return ""
	}
	if name := named(g.line()); name != "" {
		return name
	}
	switch g.Port {
	case "25", "587":
		return SMTP
	case "21":
		return FTP
	case "24":
		return LMTP
	}
	if g.starts("220-") { // more of it follows
		return named(g.Text)
	}
	return ""
}

// line is the greeting's first line, in capitals.
func (g Greeting) line() string {
	first, _, _ := strings.Cut(g.Text, "\n")
	return strings.ToUpper(strings.TrimRight(first, "\r"))
}

// starts and has say what the greeting starts with, exactly, and what its
// first line has in it, in capitals.
func (g Greeting) starts(text string) bool { return strings.HasPrefix(g.Text, text) }
func (g Greeting) has(text string) bool    { return strings.Contains(g.line(), text) }
