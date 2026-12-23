package httpcheck

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestWhichAnswersRedirect: the status decides which kind of redirect counts,
// if any.
func TestWhichAnswersRedirect(t *testing.T) {
	const page = `<meta http-equiv="refresh" content="0; url=/page/">`
	for _, c := range []struct {
		status         int
		location, want string // the path redirected to
	}{
		{200, "/header/", "/page/"},
		{299, "", "/page/"},
		{300, "/header/", "/header/"},
		{308, "/header/", "/header/"},
		{302, "", ""}, // and its page is not looked at
		{302, "http://[bad", ""},
		{404, "/header/", ""},
		{500, "/header/", ""},
	} {
		agent := ""
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			agent = r.UserAgent()
			if c.location != "" {
				w.Header().Set("Location", c.location)
			}
			w.Header().Set("Alt-Svc", `h3=":443"`)
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, page)
		}))
		report := checkerFor(t, server.Listener.Addr().String()).Check()
		server.Close()
		if report.Problem != "" || c.want == "" && (report.Location != "" || report.LocationSource != "") ||
			c.want != "" && !strings.HasSuffix(report.Location, c.want) {
			t.Errorf("%d: %+v, want %q", c.status, report, c.want)
		}
		if report.HTTP3 == "" || !strings.HasPrefix(report.Status, strconv.Itoa(c.status)) {
			t.Errorf("%d: status %q, HTTP/3 %q", c.status, report.Status, report.HTTP3)
		}
		if agent != "clavesight" {
			t.Errorf("%d: introduced as %q", c.status, agent)
		}
	}
}

// TestNoAnswerExplained: a server that is slow, one that is not there and a
// name that cannot be asked for each have their own reason.
func TestNoAnswerExplained(t *testing.T) {
	stop := make(chan struct{})
	slow := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	asked := make(chan string, 1)
	slow.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		asked <- hello.ServerName
		return nil, nil
	}}
	slow.StartTLS()
	defer slow.Close()
	defer close(stop) // first, as Close waits for the request

	checker := checkerFor(t, slow.Listener.Addr().String())
	checker.Name, checker.Timeout = "www.example.com.", 300*time.Millisecond
	if got := checker.Check().Problem; !strings.Contains(got, "no HTTP answer in time") {
		t.Errorf("slow: %q", got)
	}
	if got := <-asked; got != "www.example.com" {
		t.Errorf("asked for %q", got)
	}

	gone := httptest.NewTLSServer(nil)
	gone.Close()
	if got := checkerFor(t, gone.Listener.Addr().String()).Check().Problem; !strings.Contains(got, "no HTTP answer (probably") {
		t.Errorf("gone: %q", got)
	}
	checker.Name = "bad name"
	if got := checker.Check().Problem; !strings.Contains(got, "invalid character") {
		t.Errorf("bad name: %q", got)
	}
}

// TestAbsolute: an address that makes no sense is given as it was found.
func TestAbsolute(t *testing.T) {
	for _, c := range []struct{ base, target, want string }{
		{"https://a.test/", " /b/ ", "https://a.test/b/"},
		{"https://a.test/", "http://[bad", "http://[bad"},
		{"http://[bad", "/b/", "/b/"},
	} {
		if got := absolute(c.base, c.target); got != c.want {
			t.Errorf("%q from %q: %q, want %q", c.target, c.base, got, c.want)
		}
	}
}
