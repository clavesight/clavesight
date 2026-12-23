package scanner

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
)

// sqlConn is a connection whose TLS travels inside SQL Server's packets.
type sqlConn struct {
	net.Conn
	in  io.Reader
	out io.Writer
}

func (c sqlConn) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c sqlConn) Write(p []byte) (int, error) { return c.out.Write(p) }

// startSQLServer starts a stand-in for a SQL Server that accepts TLS inside
// TDS 7.x packets, or from the first byte (TDS 8.0), or both, or neither.
func startSQLServer(t *testing.T, tds7, strict bool) string {
	t.Helper()
	config := testTLSConfig(t, "sql.test")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				reader := bufio.NewReader(conn)
				first, err := reader.Peek(1)
				if err != nil {
					return
				}
				inside := sqlConn{conn, reader, conn}
				if first[0] == 22 && !strict || first[0] != 22 && !tds7 {
					return
				}
				if first[0] != 22 {
					accepted, err := starttls.Accept(conn, reader, starttls.MSSQL)
					if err != nil {
						return
					}
					inside.in, inside.out = accepted.Reader, accepted.Writer
				}
				_ = tls.Server(inside, config).Handshake()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	return port
}

// TestScanSQLServerBothWays: each way of starting TLS that works has a report,
// and the way that does not is explained in the other's notes. The strict-only
// server is in TestScanSQLServerStrictOnly.
func TestScanSQLServerBothWays(t *testing.T) {
	for _, c := range []struct {
		name         string
		tds7, strict bool
		service      string
		note         string // in the TDS 7.x report
	}{
		{"both", true, true, "SQL Server (TLS inside TDS 7.x, and strict TDS 8.0)", ""},
		{"TDS 7.x", true, false, "SQL Server (TLS inside TDS 7.x)", "the server did not accept a TLS handshake that way"},
		{"neither", false, false, "", "the server did not accept that either"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			report, err := Scan(Options{Host: "127.0.0.1", Port: startSQLServer(t, c.tds7, c.strict), Protocol: starttls.MSSQL, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if report.TLS == nil || acceptedAnyVersion(report.TLS) != c.tds7 {
				t.Fatalf("TDS 7.x: %+v", report.TLS)
			}
			if (report.MSSQLStrict != nil) != c.strict || c.strict && !acceptedAnyVersion(report.MSSQLStrict) {
				t.Errorf("TDS 8.0: %+v", report.MSSQLStrict)
			}
			if c.service != "" && report.Service != c.service {
				t.Errorf("service %q", report.Service)
			}
			notes := strings.Join(report.TLS.Notes, "\n")
			if strings.Contains(notes, "TDS 8.0") != (c.note != "") || !strings.Contains(notes, c.note) || strings.Contains(notes, "did not accept any TLS handshake") {
				t.Errorf("notes %q", report.TLS.Notes)
			}
		})
	}
}

// TestNotLookedAt: what a scan did not look at is said, and only for a server
// where there was something to look at.
func TestNotLookedAt(t *testing.T) {
	works := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Supported: true}}}
	fails := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{}}}
	picked := []string{"cipher_suites", "signature_schemes"}
	for name, c := range map[string]struct {
		report netreport.Server
		want   []string
	}{
		"TLS, no web request":        {netreport.Server{Protocol: ProtocolTLS, TLS: works}, []string{"https_check"}},
		"TLS, web request made":      {netreport.Server{Protocol: ProtocolTLS, TLS: works, HTTPS: &httpreport.Report{}}, nil},
		"nothing accepted":           {netreport.Server{Protocol: ProtocolTLS, TLS: fails}, nil},
		"mail":                       {netreport.Server{Protocol: ProtocolTLS, StartTLS: "smtp", TLS: works}, nil},
		"SSH":                        {netreport.Server{Protocol: "ssh"}, nil},
		"strict SQL Server":          {netreport.Server{Protocol: ProtocolTLS, MSSQLStrict: works}, nil},
		"HTTP/3 advertised":          {netreport.Server{Protocol: ProtocolTLS, TLS: works, HTTPS: &httpreport.Report{HTTP3: `h3=":443"`}}, []string{"quic_scan"}},
		"HTTP/3 advertised, scanned": {netreport.Server{Protocol: ProtocolTLS, TLS: works, HTTPS: &httpreport.Report{HTTP3: `h3=":443"`}, QUICScan: &netreport.Server{}}, nil},
		"QUIC":                       {netreport.Server{Protocol: ProtocolQUIC, TLS: works}, picked},
		"DTLS":                       {netreport.Server{Protocol: ProtocolDTLS, TLS: works}, nil},
		"VNC with TLS inside":        {netreport.Server{Protocol: "vnc", VNC: &vncreport.Report{}, TLS: works}, picked},
		"VNC without":                {netreport.Server{Protocol: "vnc", VNC: &vncreport.Report{}}, nil},
	} {
		if got := serverCoverage(&c.report, Options{}).NotLookedAt; !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The options given are kept.
	got := serverCoverage(&netreport.Server{}, Options{RedirectCheck: RedirectOff, QUICCheck: QUICCheckOff, FollowRedirects: true}).Options
	if got.RedirectCheck != "off" || got.QUICCheck != "off" || !got.FollowRedirects {
		t.Errorf("options %+v", got)
	}
}

// TestProtocolChosen: from the user's choice or the port, without connecting.
func TestProtocolChosen(t *testing.T) {
	for _, c := range []struct {
		protocol, port               string
		want, startTLS, how, service string
	}{
		{"tls", "1234", "tls", "", "chosen by user", "TLS"},
		{"tls", "443", "tls", "", "chosen by user; service name guessed from the port number", "HTTPS (TLS)"},
		{"smtp", "25", "tls", "smtp", "chosen by user", "SMTP (STARTTLS)"},
		{"ssh", "1194", "ssh", "", "chosen by user", "SSH"},
		{"quic", "443", "quic", "", "chosen by user", "QUIC"},
		{"auto", "1194", "openvpn", "", "guessed from the port number; use", "OpenVPN"},
		{"", "1194", "openvpn", "", "guessed from the port number; use", "OpenVPN"},
		{"auto", "500", "ike", "", "guessed from the port number (IKE uses UDP)", "IKE"},
		{"", "4500", "ike", "", "guessed from the port number (IKE uses UDP)", "IKE"},
	} {
		report := &netreport.Server{}
		if err := chooseProtocol(report, Options{Protocol: c.protocol, Port: c.port, Timeout: time.Second, addresses: []string{"127.0.0.1"}}); err != nil {
			t.Fatalf("%q on %s: %v", c.protocol, c.port, err)
		}
		if report.Protocol != c.want || report.StartTLS != c.startTLS || !strings.HasPrefix(report.ProtocolDetection, c.how) || !strings.HasPrefix(report.Service, c.service) {
			t.Errorf("%q on %s: %q %q, %q, service %q", c.protocol, c.port, report.Protocol, report.StartTLS, report.ProtocolDetection, report.Service)
		}
		// Only what is found by listening needs no connection of its own.
		if detectsByGreeting(Options{Protocol: c.protocol, Port: c.port}) {
			t.Errorf("%q on %s is said to be found by its greeting", c.protocol, c.port)
		}
	}
	for _, protocol := range []string{"", "auto"} {
		if !detectsByGreeting(Options{Protocol: protocol, Port: "443"}) || !guessedByProbePort(Options{Protocol: protocol, Port: "1194"}) {
			t.Errorf("%q: not found by its greeting, or not guessed on 1194", protocol)
		}
	}
	if guessedByProbePort(Options{Port: "443"}) || guessedByProbePort(Options{Port: "1194", OpenVPNKey: "a key"}) {
		t.Error("said to be a guess")
	}
	for _, name := range []string{"auto", "tls", "ssh", "ike", "quic", "openvpn", "smtp", "xmpp-server"} {
		if !slices.Contains(AllProtocols(), name) {
			t.Errorf("--protocol does not offer %q: %q", name, AllProtocols())
		}
	}
}

// TestGreetings: what cannot be told from the first bytes is an error that
// says what to do, and never a guess.
func TestGreetings(t *testing.T) {
	for _, c := range []struct{ greeting, port, protocol, startTLS, says string }{
		{"", "636", "tls", "", "waited for the client"},
		{"", "389", "tls", "ldap", "port number"},
		{"", "25", "tls", "", "waited for the client"}, // SMTP servers greet
		{"", "1723", "pptp", "", "port number"},
		{"\x15\x03\x01\x00\x02\x02\x46", "10161", "tls", "", "TLS alert"},
		{"SSH-2.0-x\r\n", "443", "ssh", "", "greeting"},
		{"* OK ready\r\n", "1", "tls", "imap", "greeting"},
		{mariaDBGreeting, "1", "tls", "mysql", "11.4.14-MariaDB"},
		{"220 hello\r\n", "1", "", "", "could be SMTP, LMTP or FTP"},
		{"Not allowed at this time\r\n", "22", "", "", "the SSH server refused the connection (\"Not allowed at this time\")"},
		{"who are you?\r\nx", "1", "", "", "unrecognised plain-text greeting \"who are you?\""},
	} {
		protocol, startTLS, how, err := classifyGreeting([]byte(c.greeting), c.port)
		if err != nil {
			how = err.Error()
		}
		if protocol != c.protocol || startTLS != c.startTLS || (err != nil) != (c.protocol == "") || !strings.Contains(how, c.says) {
			t.Errorf("%q on %s: %q %q, %q", c.greeting, c.port, protocol, startTLS, how)
		}
	}
	if got := mysqlDetection([]byte("\x10\x00\x00\x00\xff\x6a\x04Host blocked")); !strings.Contains(got, "error message") {
		t.Errorf("a MySQL error: %q", got)
	}
}

// TestHostLookedUp: the name is looked up once and the address reported.
func TestHostLookedUp(t *testing.T) {
	t.Parallel()
	port, _ := requestCounter(t)
	report, err := Scan(Options{Host: "localhost", Port: port, RedirectCheck: RedirectOff}) // and no timeout given
	if err != nil {
		t.Skip("localhost does not lead to 127.0.0.1 here: ", err)
	}
	if ip := net.ParseIP(report.Target.IPAddress); ip == nil || !ip.IsLoopback() || report.Target.Host != "localhost" || report.Target.Transport != "tcp" {
		t.Errorf("target %+v", report.Target)
	}
	if report.Coverage.Options.TimeoutSeconds != 5 {
		t.Errorf("timeout %v", report.Coverage.Options.TimeoutSeconds)
	}
	if _, err := Scan(Options{Host: "not..a.name", Port: port}); err == nil || !strings.Contains(err.Error(), `cannot find host "not..a.name"`) {
		t.Errorf("a bad name: %v", err)
	}
}

// TestRedirectsNotFollowed: a redirect that leads nowhere has a report that
// says so, one to another domain is only named, and a chain is followed only so far.
func TestRedirectsNotFollowed(t *testing.T) {
	t.Parallel()
	options := Options{Host: "127.0.0.1", Timeout: 2 * time.Second, FollowRedirects: true, RedirectCheck: RedirectOn}

	options.Port = redirectingServer(t, func() string { return "https://127.0.0.1:1/" })
	report, err := Scan(options)
	if err != nil {
		t.Fatal(err)
	}
	if next := report.RedirectScan; next == nil || acceptedAnyVersion(next.TLS) || len(next.TLS.Problems) == 0 || next.Coverage.Complete {
		t.Errorf("a closed port: %+v", next)
	}

	options.Port = redirectingServer(t, func() string { return "/login" })
	report, err = Scan(options)
	if err != nil {
		t.Fatal(err)
	}
	if note := report.HTTPS.RedirectNote; report.RedirectScan != nil || !strings.Contains(note, "stays on the same server") {
		t.Errorf("another page: note %q", note)
	}

	options.Port = redirectingServer(t, func() string { return "https://www.example.com/" })
	report, err = Scan(options)
	if err != nil {
		t.Fatal(err)
	}
	if note := report.HTTPS.RedirectNote; report.RedirectScan != nil || !strings.Contains(note, "outside the domain 127.0.0.1") {
		t.Errorf("another domain: note %q", note)
	}

	next := redirectingServer(t, func() string { return "" })
	for range maxRedirects + 1 {
		to := "https://127.0.0.1:" + next + "/"
		next = redirectingServer(t, func() string { return to })
	}
	options.Port = next
	report, err = Scan(options)
	if err != nil {
		t.Fatal(err)
	}
	followed := 0
	for ; report.RedirectScan != nil; report = report.RedirectScan {
		if report.HTTPS.RedirectNote != "scanned: see the redirect target's report" {
			t.Errorf("note %q", report.HTTPS.RedirectNote)
		}
		followed++
	}
	if followed != maxRedirects || !strings.Contains(report.HTTPS.RedirectNote, "3 redirects have already been followed") {
		t.Errorf("%d followed, then %q", followed, report.HTTPS.RedirectNote)
	}
}

// TestHTTP3AdvertsFollowed: adverts for the server itself are scanned however
// they name it, and those that lead nowhere are explained.
func TestHTTP3AdvertsFollowed(t *testing.T) {
	t.Parallel()
	port := startQUICServer(t, []tls.CurveID{tls.CurveP256})
	for _, c := range []struct {
		name, advert string // the --sni name
		note         string
	}{
		{"www.example.com", `h3=":` + port + `"`, "scanned: see"},
		{"www.example.com", `h3="WWW.example.com:` + port + `"`, "scanned: see"},
		{"www.example.com", `h3="127.0.0.1:` + port + `"; ma=60`, "scanned: see"},
		{"", `h3="other.example.net:443"`, "outside the domain 127.0.0.1"},
		{"", `h3=":"`, "could not be read"},
		{"", `h3="nonsense"`, "could not be read"},
		{"", `h3=":nonsense"`, ""},
	} {
		report := &netreport.Server{Target: netreport.Target{Host: "127.0.0.1"}, HTTPS: &httpreport.Report{HTTP3: c.advert}}
		checkHTTP3(report, Options{Host: "127.0.0.1", ServerName: c.name, Port: "443", Timeout: time.Second, FollowRedirects: true})
		scanned := strings.HasPrefix(c.note, "scanned")
		if (report.QUICScan != nil) != scanned && c.note != "" || !strings.Contains(report.HTTPS.HTTP3Note, c.note) {
			t.Errorf("%s: note %q", c.advert, report.HTTPS.HTTP3Note)
		}
		if scanned && (report.QUICScan.Target.Host != "127.0.0.1" || report.QUICScan.TLS.ServerNameSent != c.name || report.QUICScan.Service != netreport.HTTP3Service) {
			t.Errorf("%s: scanned %+v, sent %q", c.advert, report.QUICScan.Target, report.QUICScan.TLS.ServerNameSent)
		}
	}
	// A server with none is left alone.
	report := &netreport.Server{HTTPS: &httpreport.Report{}}
	if checkHTTP3(report, Options{}); report.HTTPS.HTTP3Note != "" {
		t.Errorf("note %q", report.HTTPS.HTTP3Note)
	}
}

// TestLateGreetingLeftAlone: only a server that was taken for TLS because it
// was silent, and then failed, is waited on for a greeting. The address leads
// nowhere, so one that is waited on stays as it was at once; what this checks
// is what is made of a greeting that the TLS probes already received.
func TestLateGreetingLeftAlone(t *testing.T) {
	t.Parallel()
	report := func(greeting string) *netreport.Server {
		return &netreport.Server{Protocol: ProtocolTLS, ProtocolDetection: silentDetection, TLS: &tlsreport.Report{PlainTextStart: []byte(greeting)}}
	}
	scan := func(r *netreport.Server) error {
		return retryOnLateGreeting(r, Options{Host: "127.0.0.1", Port: "2222", Timeout: 200 * time.Millisecond}, "127.0.0.1:1")
	}
	const ssh = "SSH-2.0-Late\r\n"
	r := report(ssh)
	if err := scan(r); err != nil || r.Protocol != "ssh" || r.TLS != nil || r.Service != "SSH" ||
		!strings.Contains(r.ProtocolDetection, "greeting, which came late (") {
		t.Errorf("late SSH: error %v, protocol %q, service %q, detection %q", err, r.Protocol, r.Service, r.ProtocolDetection)
	}
	if err := scan(report("who are you?\n")); err == nil || !strings.Contains(err.Error(), "silent at first, then sent a greeting that is not recognised") {
		t.Errorf("not recognised: %v", err)
	}
	// Of this greeting the probes received only the start.
	r = report("SSH-2")
	address := startListener(t, ssh)
	err := retryOnLateGreeting(r, Options{Host: "127.0.0.1", Port: "2222", Timeout: time.Second}, address)
	if err != nil || r.Protocol != "ssh" {
		t.Errorf("the start of a greeting: error %v, protocol %q, detection %q", err, r.Protocol, r.ProtocolDetection)
	}
	r = report("220 m")
	address = startListener(t, "220 mail.example.com ESMTP\r\n")
	if err := retryOnLateGreeting(r, Options{Host: "127.0.0.1", Port: "2525", Timeout: 300 * time.Millisecond}, address); err != nil || r.StartTLS != "smtp" {
		t.Errorf("the start of a mail server's: error %v, %q", err, r.StartTLS)
	}

	for name, change := range map[string]func(*netreport.Server){
		"found another way":   func(r *netreport.Server) { r.ProtocolDetection = "chosen by user" },
		"another protocol":    func(r *netreport.Server) { r.Protocol = "quic" },
		"STARTTLS":            func(r *netreport.Server) { r.StartTLS = "ldap" },
		"no TLS result":       func(r *netreport.Server) { r.TLS = nil },
		"a version accepted":  func(r *netreport.Server) { r.TLS.ProtocolVersions = []tlsreport.VersionReport{{Supported: true}} },
		"an alert":            func(r *netreport.Server) { r.TLS.AnsweredWithAlert = true },
		"nothing, and closed": func(r *netreport.Server) { r.TLS.PlainTextStart = nil },
		"a TLS alert":         func(r *netreport.Server) { r.TLS.PlainTextStart = []byte("\x15\x03") },
		"a TLS handshake":     func(r *netreport.Server) { r.TLS.PlainTextStart = []byte("\x16\x03") },
	} {
		r := report(ssh)
		change(r)
		protocol, tls := r.Protocol, r.TLS
		if err := scan(r); err != nil || r.Protocol != protocol || r.TLS != tls {
			t.Errorf("%s: error %v, protocol %q", name, err, r.Protocol)
		}
	}
}

// TestWebNameFromTheRequest: a web server that chooses no protocol in the
// handshake is known by its answer to the request, where one was made.
func TestWebNameFromTheRequest(t *testing.T) {
	for _, c := range []struct {
		port, status, want string
	}{{"7443", "200 OK", webService}, {"7443", "", "TLS"}, {"6514", "200 OK", ""}} {
		report := &netreport.Server{Protocol: ProtocolTLS, HTTPS: &httpreport.Report{Status: c.status}}
		nameService(report, c.port)
		before, how := report.Service, report.ProtocolDetection
		nameWebServer(report, Options{Host: "127.0.0.1", Port: c.port, Timeout: time.Second}, "127.0.0.1:1")
		if c.want == "" {
			c.want = before
		}
		if report.Service != c.want || (report.ProtocolDetection != how) != (c.want == webService) {
			t.Errorf("%+v: %q, %q", c, report.Service, report.ProtocolDetection)
		}
	}
}

// TestMailServerGetsNoWebRequest: only plain TLS that works is asked for a page.
func TestMailServerGetsNoWebRequest(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	defer server.Close()
	server.Start() // plain HTTP: no TLS version is accepted
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	report, err := Scan(Options{Host: "127.0.0.1", Port: port, Protocol: ProtocolTLS, Timeout: time.Second, RedirectCheck: RedirectOn})
	if err != nil {
		t.Fatal(err)
	}
	if report.HTTPS != nil || report.HTTPSNote != "" || report.Service != "TLS" {
		t.Errorf("HTTPS %+v, note %q, service %q", report.HTTPS, report.HTTPSNote, report.Service)
	}
}

// leadsTo is a way of connecting that leads to one address, whichever is asked
// for, so that a test can give a server any port number without listening on it.
type leadsTo string

func (to leadsTo) Dial(network, _ string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, string(to), timeout)
}

func (leadsTo) ListenPacket() (net.PacketConn, error) { return nil, errors.New("not used here") }

// TestNothingOverTCP: a port usually used over UDP (DTLS) is tried that way if
// nothing listens on it over TCP, and only then.
func TestNothingOverTCP(t *testing.T) {
	choose := func(port, address string) (*netreport.Server, error) {
		report := &netreport.Server{Target: netreport.Target{IPAddress: "127.0.0.1"}}
		return report, chooseProtocol(report, Options{Host: "127.0.0.1", Port: port, Timeout: 300 * time.Millisecond,
			Via: leadsTo(address), addresses: []string{"127.0.0.1"}})
	}
	const closed = "127.0.0.1:1"
	report, err := choose("5684", closed)
	if err != nil || report.Protocol != ProtocolDTLS || report.StartTLS != "" || !strings.Contains(report.ProtocolDetection, "nothing answers over TCP, and this is a usual DTLS port") {
		t.Errorf("DTLS's port: error %v, %q, %q", err, report.Protocol, report.ProtocolDetection)
	}
	if _, err := choose("8443", closed); !errors.Is(err, errCannotConnect) {
		t.Errorf("another port: %v", err)
	}
	if _, err := choose("5684", startListener(t, "who are you?\r\n")); err == nil || errors.Is(err, errCannotConnect) {
		t.Errorf("something else that answers: %v", err)
	}
}

// TestDomainForXMPP: a chat server is asked for the domain given with --sni,
// or else the host's name, and never for an address.
func TestDomainForXMPP(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ host, serverName, want string }{
		{"chat.test", "", "to='chat.test'"}, {"chat.test", "example.test", "to='example.test'"}, {"127.0.0.1", "", ""},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		asked := make(chan string, 100)
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				buffer := make([]byte, 1024)
				n, _ := conn.Read(buffer)
				asked <- string(buffer[:n])
				conn.Close()
			}
		}()
		report := &netreport.Server{Protocol: ProtocolTLS, StartTLS: starttls.XMPP}
		if err := runScan(report, Options{Host: c.host, ServerName: c.serverName, Timeout: 500 * time.Millisecond}, listener.Addr().String()); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-asked:
			got = strings.ReplaceAll(got, `"`, "'")
			if c.want == "" && strings.Contains(got, "127.0.0.1") || !strings.Contains(got, c.want) {
				t.Errorf("%s, --sni %q: %q", c.host, c.serverName, got)
			}
		default:
			if c.want != "" {
				t.Errorf("%s: nothing was sent; problems %q", c.host, report.TLS.Problems)
			}
		}
	}
}
