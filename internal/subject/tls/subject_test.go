package tls

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestWithQUIC: a web server's summary lines cover the QUIC service it
// advertised. When both agree, the TLS lines stay as they are; when not,
// the weaker word wins and both are named.
func TestWithQUIC(t *testing.T) {
	line := func(state, reason string) judgement.Line { return judgement.Line{State: state, Reason: reason} }
	only := subject.Summary{KeyExchange: line("PQ only", "X25519MLKEM768"), Certificate: line("PQ", ""), Status: line("Ready", "")}
	fallback := subject.Summary{KeyExchange: line("PQ with fallback", "X25519MLKEM768; also accepts classical key exchange"), Certificate: line("Classical", ""), Status: line("Ready", "")}
	none := subject.Summary{KeyExchange: line("No PQ", "no post-quantum key exchange"), Certificate: line("Classical", ""), Status: line("Key exchange not ready", "")}
	unknown := subject.Summary{KeyExchange: line("Unknown", "no TLS version was accepted"), Certificate: line("Unknown", ""), Status: line("Unknown", "")}
	cases := []struct {
		name      string
		tls, quic subject.Summary
		want      subject.Summary
	}{
		{"both the same", fallback, fallback, fallback},
		{"QUIC without", only, none, subject.Summary{KeyExchange: line("No PQ", "TLS PQ only, QUIC No PQ"), Certificate: line("Classical", "TLS PQ, QUIC Classical"), Status: line("Key exchange not ready", "TLS Ready, QUIC Key exchange not ready")}},
		{"TLS without", none, fallback, subject.Summary{KeyExchange: line("No PQ", "TLS No PQ, QUIC PQ with fallback"), Certificate: line("Classical", ""), Status: line("Key exchange not ready", "TLS Key exchange not ready, QUIC Ready")}},
		{"QUIC unknown", only, unknown, subject.Summary{KeyExchange: line("Unknown", "TLS PQ only, QUIC Unknown"), Certificate: line("Unknown", "TLS PQ, QUIC Unknown"), Status: line("Unknown", "TLS Ready, QUIC Unknown")}},
		{"one without, one unknown", none, unknown, subject.Summary{KeyExchange: line("No PQ", "TLS No PQ, QUIC Unknown"), Certificate: line("Unknown", "TLS Classical, QUIC Unknown"), Status: line("Key exchange not ready", "TLS Key exchange not ready, QUIC Unknown")}},
	}
	for _, c := range cases {
		if got := tlsanswer.WithQUIC(c.tls, c.quic); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

// TestQUICNotAnswering: a QUIC service that could not be checked leaves the
// answer to TLS, and is mentioned.
func TestQUICNotAnswering(t *testing.T) {
	report := &netreport.Server{
		TLS:      &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}}},
		QUICScan: &netreport.Server{TLS: &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}}},
	}
	want := "No PQ (no post-quantum key exchange; its QUIC service could not be checked)"
	if got := (Subject{}).Summary(report); got.KeyExchange.String() != want || got.Status.State != judgement.KeyExchangeNotReady {
		t.Errorf("got %+v", got)
	}
}
