package scanner

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

func TestNameWebServer(t *testing.T) {
	web := httptest.NewTLSServer(http.NotFoundHandler())
	defer web.Close()
	// A TLS server that is not a web server: it chooses no protocol.
	other, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	go func() {
		for {
			conn, err := other.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			conn.Close()
		}
	}()

	for _, c := range []struct {
		address, port, want string
	}{
		{web.Listener.Addr().String(), "7443", webService},
		{other.Addr().String(), "7443", "TLS"},
		// A port that says what it is keeps its name, unasked.
		{web.Listener.Addr().String(), "993", "IMAPS (TLS)"},
	} {
		host, _, err := net.SplitHostPort(c.address)
		if err != nil {
			t.Fatal(err)
		}
		report := &netreport.Server{Protocol: ProtocolTLS}
		nameService(report, c.port)
		nameWebServer(report, Options{Host: host, Port: c.port, Timeout: 5 * time.Second}, c.address)
		if report.Service != c.want {
			t.Errorf("%s as port %s: %q, want %q", c.address, c.port, report.Service, c.want)
		}
	}
}
