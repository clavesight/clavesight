package tls

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestWithQUIC: a web server's summary lines cover the QUIC service it
// advertised. When both agree, the TLS lines stay as they are; when not,
// the weaker word wins and both are named.
func TestWithQUIC(t *testing.T) {
	protected := subject.Summary{Harvest: judgement.Line{State: "protected", Reason: "X25519MLKEM768"}, Certificate: judgement.Line{State: "post-quantum"}, Status: judgement.Line{State: "PQC safe"}}
	partly := subject.Summary{Harvest: judgement.Line{State: "partly protected", Reason: "offers X25519MLKEM768; still accepts older key exchange"}, Certificate: judgement.Line{State: "not post-quantum"}, Status: judgement.Line{State: "not yet"}}
	exposed := subject.Summary{Harvest: judgement.Line{State: "exposed", Reason: "no post-quantum key exchange"}, Certificate: judgement.Line{State: "not post-quantum"}, Status: judgement.Line{State: "not yet"}}
	unknown := subject.Summary{Harvest: judgement.Line{State: "unknown", Reason: "no TLS version was accepted"}, Certificate: judgement.Line{State: "unknown"}, Status: judgement.Line{State: "unknown"}}
	cases := []struct {
		name      string
		tls, quic subject.Summary
		want      subject.Summary
	}{
		{"both the same", partly, partly, partly},
		{"QUIC exposed", protected, exposed, subject.Summary{Harvest: judgement.Line{State: "partly protected", Reason: "TLS protected, QUIC exposed"}, Certificate: judgement.Line{State: "not post-quantum", Reason: "TLS post-quantum, QUIC not post-quantum"}, Status: judgement.Line{State: "not yet", Reason: "TLS PQC safe, QUIC not yet"}}},
		{"TLS exposed", exposed, partly, subject.Summary{Harvest: judgement.Line{State: "partly protected", Reason: "TLS exposed, QUIC partly protected"}, Certificate: judgement.Line{State: "not post-quantum"}, Status: judgement.Line{State: "not yet"}}},
		{"QUIC unknown", protected, unknown, subject.Summary{Harvest: judgement.Line{State: "partly protected", Reason: "TLS protected, QUIC unknown"}, Certificate: judgement.Line{State: "unknown", Reason: "TLS post-quantum, QUIC unknown"}, Status: judgement.Line{State: "unknown", Reason: "TLS PQC safe, QUIC unknown"}}},
		{"exposed and unknown", exposed, unknown, subject.Summary{Harvest: judgement.Line{State: "exposed", Reason: "TLS exposed, QUIC unknown"}, Certificate: judgement.Line{State: "unknown", Reason: "TLS not post-quantum, QUIC unknown"}, Status: judgement.Line{State: "unknown", Reason: "TLS not yet, QUIC unknown"}}},
	}
	for _, c := range cases {
		if got := tlsanswer.WithQUIC(c.tls, c.quic); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}
