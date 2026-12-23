package httpcheck

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/httpreport"
)

// checkerFor returns a Checker for a local test server.
func checkerFor(t *testing.T, address string) Checker {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return Checker{Address: address, Name: "www.example.test", Port: port, Timeout: 2 * time.Second}
}

func TestRedirect(t *testing.T) {
	// A server that sends everyone on with a bare path; the report should
	// turn it into a full address.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "www.example.test:") {
			t.Errorf("Host header %q", r.Host)
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer server.Close()

	checker := checkerFor(t, server.Listener.Addr().String())
	report := checker.Check()
	want := "https://www.example.test:" + checker.Port + "/login"
	if report.Problem != "" || report.Status != "302 Found" || report.Location != want || report.LocationSource != httpreport.SourceHTTP {
		t.Errorf("got %+v, want status 302 and location %s", report, want)
	}
}

func TestNoRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hello"))
	}))
	defer server.Close()

	report := checkerFor(t, server.Listener.Addr().String()).Check()
	if report.Problem != "" || report.Status != "200 OK" || report.Location != "" {
		t.Errorf("got %+v", report)
	}
}

func TestNotAWebServer(t *testing.T) {
	// A TLS server that answers like an IMAP server, not a web server.
	certificate := httptest.NewUnstartedServer(nil)
	certificate.StartTLS() // only to borrow its test certificate
	config := certificate.TLS
	certificate.Close()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("* OK IMAP ready\r\n"))
		time.Sleep(200 * time.Millisecond)
	}()

	report := checkerFor(t, listener.Addr().String()).Check()
	if report.Status != "" || !strings.Contains(report.Problem, "not a web server") {
		t.Errorf("got %+v", report)
	}
}

func TestRequestedURL(t *testing.T) {
	tests := map[[2]string]string{
		{"example.com", "443"}:  "https://example.com/",
		{"example.com", "8443"}: "https://example.com:8443/",
		{"192.0.2.1", "443"}:    "https://192.0.2.1/",
		{"2001:db8::1", "443"}:  "https://[2001:db8::1]/",
		{"2001:db8::1", "4433"}: "https://[2001:db8::1]:4433/",
		{"fe80::1%eth0", "443"}: "https://[fe80::1]/",
	}
	for input, want := range tests {
		if got := requestedURL(input[0], input[1]); got != want {
			t.Errorf("requestedURL(%q, %q) = %q, want %q", input[0], input[1], got, want)
		}
	}
}

// The HTTP/3 offer is found wherever it is: in a list, or in a second header
// (a proxy may add one to the server's own).
func TestHTTP3Offer(t *testing.T) {
	for want, headers := range map[string][]string{
		`h3=":443"; ma=86400`: {`h2=":443"`, `h3-29=":443", h3=":443"; ma=86400`},
		`h3=":8443"`:          {`h3=":8443"`},
		"":                    {`h2=":443"`, "clear"},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Alt-Svc"] = headers
		}))
		if got := checkerFor(t, server.Listener.Addr().String()).Check().HTTP3; got != want {
			t.Errorf("%q: %q, want %q", headers, got, want)
		}
		server.Close()
	}
}
