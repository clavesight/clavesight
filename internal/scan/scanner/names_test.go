package scanner

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestHTTP3Options: an advertised service is asked for the site that
// advertised it, wherever it is (RFC 7838, section 2.1).
func TestHTTP3Options(t *testing.T) {
	for _, c := range []struct {
		host, serverName string // as scanned
		advertised       string
		wantHost, want   string
	}{
		{"www.example.com", "", "www.example.com", "www.example.com", ""},
		{"www.example.com", "", "quic.example.com", "quic.example.com", "www.example.com"},
		{"192.0.2.1", "www.example.com", "192.0.2.1", "192.0.2.1", "www.example.com"},
		{"192.0.2.1", "www.example.com.", "quic.example.com", "quic.example.com", "www.example.com"},
	} {
		next := http3Options(Options{Host: c.host, ServerName: c.serverName, Port: "443", Protocol: ProtocolAuto}, c.advertised, "8443")
		if next.Host != c.wantHost || next.ServerName != c.want || next.Port != "8443" || next.Protocol != ProtocolQUIC || !next.advertisedQUIC {
			t.Errorf("%+v: %+v", c, next)
		}
	}
}

// TestRedirectToAnotherPort: a server scanned by its address, with its name
// given, sends visitors to another port of that name. It is the same machine
// that is scanned next, whatever the name leads to elsewhere (here, nowhere).
func TestRedirectToAnotherPort(t *testing.T) {
	t.Parallel()
	const name = "www.nowhere.invalid"
	asked := make(chan string, 1)
	second := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked <- r.TLS.ServerName }))
	t.Cleanup(second.Close)
	_, port, _ := net.SplitHostPort(second.Listener.Addr().String())
	first := redirectingServer(t, func() string { return "https://" + name + ":" + port + "/" })

	report, err := Scan(Options{Host: "127.0.0.1", ServerName: name, Port: first, Timeout: 2 * time.Second, FollowRedirects: true, RedirectCheck: RedirectOn})
	if err != nil {
		t.Fatal(err)
	}
	next := report.RedirectScan
	if next == nil || next.TLS == nil || !acceptedAnyVersion(next.TLS) {
		t.Fatalf("not scanned: %q", report.HTTPS.RedirectNote)
	}
	if got := <-asked; next.Target.IPAddress != "127.0.0.1" || next.TLS.ServerNameSent != name || got != name {
		t.Errorf("target %+v, sent %q, asked for %q", next.Target, next.TLS.ServerNameSent, got)
	}
}

// TestFullName: a name that ends in a dot is the same as one without.
func TestFullName(t *testing.T) {
	name := scannedName(Options{Host: "www.example.com."})
	if _, _, note := redirectTarget("https://www.example.com/login", name, "443"); !strings.Contains(note, "stays on the same server") {
		t.Errorf("scanned as %q: note %q", name, note)
	}
}

// TestStopAtMySQLThatIsSlow: a database that greets late is left alone too, as
// soon as it is known for one.
func TestStopAtMySQLThatIsSlow(t *testing.T) {
	t.Parallel()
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
			time.AfterFunc(700*time.Millisecond, func() {
				_, _ = conn.Write([]byte(mariaDBGreeting))
				conn.Close()
			})
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	for _, stop := range []bool{true, false} {
		report, err := Scan(Options{Host: host, Port: port, Timeout: 200 * time.Millisecond, StopAtMySQL: stop, RedirectCheck: RedirectOff})
		if errors.Is(err, ErrMySQLLeftAlone) != stop || !stop && (err != nil || report.StartTLS != "mysql") {
			t.Errorf("stop %v: error %v, report %+v", stop, err, report)
		}
	}
}

// TestRefusedNameKeepsItsResult: a server that will not have the site name is
// scanned without it, and the result is still filed under the site asked for:
// it must not take the place of the address's own.
func TestRefusedNameKeepsItsResult(t *testing.T) {
	t.Parallel()
	const name = "www.nowhere.invalid"
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName == name {
			return nil, errors.New("no site for this name")
		}
		return nil, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	for asked, only := range map[string]bool{"": false, name: false, name + ".": true} {
		report, err := Scan(Options{Host: "127.0.0.1", ServerName: asked, OnlyThisName: only, Port: port, Protocol: ProtocolTLS,
			Timeout: 2 * time.Second, RedirectCheck: RedirectOff, QUICCheck: QUICCheckOff})
		if err != nil {
			t.Fatal(err)
		}
		if want := strings.TrimSuffix(asked, "."); report.Target.Name != want || acceptedAnyVersion(report.TLS) == only {
			t.Errorf("%q: filed under %q, accepted %v", asked, report.Target.Name, acceptedAnyVersion(report.TLS))
		}
	}
}
