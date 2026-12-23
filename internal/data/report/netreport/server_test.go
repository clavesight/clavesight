package netreport

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestNoteName checks when a server gets a name besides its host.
func TestNoteName(t *testing.T) {
	sent := func(name string) *tlsreport.Report { return &tlsreport.Report{ServerNameSent: name} }
	for _, test := range []struct {
		host, before string
		tls, strict  *tlsreport.Report
		want         string
	}{
		{"192.0.2.1", "", sent("www.example.com"), nil, "www.example.com"},
		{"www.example.com", "", sent("WWW.example.com"), nil, ""},
		{"www.example.com.", "", sent("www.example.com"), nil, ""}, // the last dot is never sent
		{"192.0.2.1", "ORCL", sent("www.example.com"), nil, "ORCL"},
		{"192.0.2.1", "", nil, sent("sql.example.com"), "sql.example.com"},
		{"192.0.2.1", "", sent("a.example"), sent("b.example"), "a.example"},
		{"192.0.2.1", "", nil, nil, ""},
	} {
		s := &Server{Target: Target{Host: test.host, Name: test.before}, TLS: test.tls, MSSQLStrict: test.strict}
		s.NoteName()
		if s.Target.Name != test.want {
			t.Errorf("%s: named %q, want %q", test.host, s.Target.Name, test.want)
		}
	}
}

func TestTransport(t *testing.T) {
	for _, test := range []struct{ protocol, recorded, want string }{
		{"tls", "", TransportTCP}, {"ssh", "", TransportTCP}, {"ike", "", TransportUDP}, {"quic", "", TransportUDP},
		{"dtls", "", TransportUDP}, {"ike", TransportTCP, TransportTCP}, {"tls", TransportUDP, TransportUDP},
	} {
		if got := (&Server{Protocol: test.protocol, Target: Target{Transport: test.recorded}}).Transport(); got != test.want {
			t.Errorf("%s, recorded as %q: %s", test.protocol, test.recorded, got)
		}
	}
}
