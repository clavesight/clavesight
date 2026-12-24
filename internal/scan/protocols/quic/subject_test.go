package quic

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
)

// TestServiceNamed: the service is what answered, and a port where nothing
// did keeps its general name and is said to be silent.
func TestServiceNamed(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	good := startServer(t, []tls.CurveID{tls.CurveP256})
	dns := startServerWith(t, []tls.CurveID{tls.CurveP256}, func(c *tls.Config) { c.NextProtos = []string{"doq"} })
	both := inFrontOf(t, func(n int) string {
		if n == 2 { // asked for DNS over QUIC
			return dns
		}
		return good
	})
	for _, c := range []struct {
		address, service string
		noAnswer         bool
	}{
		{good, "QUIC (HTTP/3)", false},
		{both, "QUIC (HTTP/3) and DNS over QUIC", false},
		{silent.LocalAddr().String(), "QUIC", true},
	} {
		report := &netreport.Server{Service: "QUIC"}
		noAnswer, err := Carrier{}.Scan(report, protocol.Target{Address: c.address, Host: "127.0.0.1", Timeout: 300 * time.Millisecond})
		if err != nil || noAnswer != c.noAnswer || report.Service != c.service || report.TLS == nil {
			t.Errorf("%s: %q, no answer %v, error %v", c.service, report.Service, noAnswer, err)
		}
	}
}
