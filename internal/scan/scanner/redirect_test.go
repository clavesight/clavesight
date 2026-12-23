package scanner

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

func TestSameDomain(t *testing.T) {
	tests := []struct {
		scanned, target string
		want            bool
	}{
		{"vpn.example.com", "gw2.example.com", true},
		{"vpn.example.com", "example.com", true},
		{"vpn.example.com", "a.b.example.com", true},
		{"example.com", "www.example.com", true},
		{"example.com", "example.net", false},
		{"vpn.example.com", "login.microsoftonline.com", false},
		{"vpn.example.com", "badexample.com", false},
		{"www.example.co.uk", "vpn.example.co.uk", true},
		{"example.co.uk", "other.co.uk", false}, // co.uk is far too broad
		{"vpn.example.de", "www.example.de", true},
		{"www.example.de", "example.de", true},
		{"www.example.de", "other.de", false},
		{"vpn.example.io", "sso.example.io", true},
		{"a.b.example.com", "example.com", true},
		// Shared hosting: each customer's name is a domain of its own.
		{"tenant.herokuapp.com", "other.herokuapp.com", false},
		{"x.azurewebsites.net", "y.azurewebsites.net", false},
		{"x.cloudfront.net", "y.cloudfront.net", false},
		{"herokuapp.com", "other.herokuapp.com", false},
		// Names in a private network, and names of a single word.
		{"vpn.office.lan", "gw.office.lan", true},
		{"intranet", "intranet", true},
		{"intranet", "other", false},
		{"VPN.Example.COM.", "gw.example.com", true},
		{"192.0.2.1", "192.0.2.1", true},
		{"192.0.2.1", "192.0.2.2", false},
		{"example.com", "192.0.2.1", false},
	}
	for _, test := range tests {
		if got := sameDomain(test.scanned, test.target); got != test.want {
			t.Errorf("sameDomain(%q, %q) = %v, want %v", test.scanned, test.target, got, test.want)
		}
	}
}

func TestRedirectTarget(t *testing.T) {
	tests := []struct {
		location         string
		host, port, note string
	}{
		{"https://gw2.example.com/portal", "gw2.example.com", "443", ""},
		{"https://GW2.example.com:8443/", "gw2.example.com", "8443", ""},
		{"http://example.com/", "", "", "plain HTTP"},
		{"ftp://example.com/", "", "", "not HTTPS"},
		{"https://vpn.example.com/login", "vpn.example.com", "443", "same server"},
		{"https:///nohost", "", "", "could not be read"},
	}
	for _, test := range tests {
		host, port, note := redirectTarget(test.location, "vpn.example.com", "443")
		if host != test.host || port != test.port || !strings.Contains(note, test.note) || (test.note == "" && note != "") {
			t.Errorf("%s: got %q %q %q", test.location, host, port, note)
		}
	}
}

// redirectingServer starts a local HTTPS server that sends every visitor
// to target (worked out when the request arrives, so two servers can point
// at each other), or answers "hello" if target returns "".
func redirectingServer(t *testing.T, target func() string) string {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if location := target(); location != "" {
			http.Redirect(w, r, location, http.StatusMovedPermanently)
			return
		}
		w.Write([]byte("hello"))
	}))
	t.Cleanup(server.Close)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return port
}

func TestFollowRedirect(t *testing.T) {
	t.Parallel()
	finalPort := redirectingServer(t, func() string { return "" })
	firstPort := redirectingServer(t, func() string { return "https://127.0.0.1:" + finalPort + "/portal" })

	// Without --follow-redirects: reported, not scanned.
	report, err := Scan(Options{Host: "127.0.0.1", Port: firstPort, Timeout: 2 * time.Second, RedirectCheck: RedirectOn})
	if err != nil {
		t.Fatal(err)
	}
	if report.HTTPS == nil || report.HTTPS.Status != "301 Moved Permanently" || !strings.Contains(report.HTTPS.RedirectNote, "--follow-redirects") {
		t.Fatalf("HTTPS check: %+v", report.HTTPS)
	}
	if report.RedirectScan != nil {
		t.Error("the redirect was scanned without --follow-redirects")
	}

	// With it: the second server is scanned and its report included.
	report, err = Scan(Options{Host: "127.0.0.1", Port: firstPort, Timeout: 2 * time.Second, FollowRedirects: true, RedirectCheck: RedirectOn})
	if err != nil {
		t.Fatal(err)
	}
	next := report.RedirectScan
	if next == nil || next.Target.Port.String() != finalPort || next.TLS == nil || !acceptedAnyVersion(next.TLS) {
		t.Fatalf("redirect target report: %+v", next)
	}
	if next.HTTPS == nil || next.HTTPS.Status != "200 OK" || next.RedirectScan != nil {
		t.Errorf("redirect target's own HTTPS check: %+v", next.HTTPS)
	}
	if !strings.Contains(next.ProtocolDetection, "followed an HTTPS redirect") {
		t.Errorf("detection: %q", next.ProtocolDetection)
	}
}

func TestRedirectCircle(t *testing.T) {
	t.Parallel()
	// Two servers that send visitors to each other: each is scanned once.
	var portA, portB string
	portA = redirectingServer(t, func() string { return "https://127.0.0.1:" + portB + "/" })
	portB = redirectingServer(t, func() string { return "https://127.0.0.1:" + portA + "/" })

	report, err := Scan(Options{Host: "127.0.0.1", Port: portA, Timeout: 2 * time.Second, FollowRedirects: true, RedirectCheck: RedirectOn})
	if err != nil {
		t.Fatal(err)
	}
	if report.RedirectScan == nil || report.RedirectScan.RedirectScan != nil {
		t.Fatalf("expected exactly one redirect scanned: %+v", report.RedirectScan)
	}
	if note := report.RedirectScan.HTTPS.RedirectNote; !strings.Contains(note, "already scanned") {
		t.Errorf("note: %q", note)
	}
}

func TestNoHTTPSCheckOnMailPorts(t *testing.T) {
	// checkHTTPS does nothing on a port that never carries HTTPS.
	report := &netreport.Server{}
	checkHTTPS(report, Options{Host: "127.0.0.1", Port: "993", Timeout: time.Second}, "127.0.0.1:1")
	if report.HTTPS != nil || report.HTTPSNote != "" {
		t.Errorf("checked IMAPS for a web page: %+v %q", report.HTTPS, report.HTTPSNote)
	}
}

// requestCounter starts a local TLS server that counts the web requests it
// receives, and returns its port and the counter.
func requestCounter(t *testing.T) (string, *int32) {
	t.Helper()
	var count int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.Write([]byte("hello"))
	}))
	t.Cleanup(server.Close)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return port, &count
}

func TestRedirectCheckModes(t *testing.T) {
	t.Parallel()
	// The test server's port is random, so it is not a usual web port.
	port, count := requestCounter(t)
	scan := func(mode string) *netreport.Server {
		report, err := Scan(Options{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second, RedirectCheck: mode})
		if err != nil {
			t.Fatal(err)
		}
		return report
	}

	// Auto (and empty): no request on an unusual port, and the report says so.
	for _, mode := range []string{"", RedirectAuto} {
		report := scan(mode)
		if report.HTTPS != nil || !strings.Contains(report.HTTPSNote, "--redirect-check on") {
			t.Errorf("mode %q: HTTPS %+v, note %q", mode, report.HTTPS, report.HTTPSNote)
		}
		// It is known for a web server all the same, by the handshake.
		if report.Service != webService || report.Target.Transport != "tcp" || report.ScanDurationSeconds <= 0 {
			t.Errorf("service %q, transport %q, took %v", report.Service, report.Target.Transport, report.ScanDurationSeconds)
		}
	}
	// Off: no request, and nothing said.
	if report := scan(RedirectOff); report.HTTPS != nil || report.HTTPSNote != "" {
		t.Errorf("off: HTTPS %+v, note %q", report.HTTPS, report.HTTPSNote)
	}
	if n := atomic.LoadInt32(count); n != 0 {
		t.Fatalf("%d web requests were made when none should have been", n)
	}
	// On: the request is made.
	if report := scan(RedirectOn); report.HTTPS == nil || report.HTTPSNote != "" {
		t.Errorf("on: HTTPS %+v, note %q", report.HTTPS, report.HTTPSNote)
	}
	if n := atomic.LoadInt32(count); n != 1 {
		t.Errorf("%d web requests with --redirect-check on, want 1", n)
	}
}

func TestWebPortsGetTheCheckInAutoMode(t *testing.T) {
	// Nothing listens at the address, so the request fails, but it is made:
	// an answer or a problem is recorded, and no "not made" note.
	for _, port := range []string{"443", "8443", "10443"} {
		report := &netreport.Server{}
		checkHTTPS(report, Options{Host: "127.0.0.1", Port: port, Timeout: time.Second}, "127.0.0.1:1")
		if report.HTTPS == nil || report.HTTPSNote != "" {
			t.Errorf("port %s: HTTPS %+v, note %q", port, report.HTTPS, report.HTTPSNote)
		}
	}
}
