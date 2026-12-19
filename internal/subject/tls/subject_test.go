package tls

import (
	"testing"

	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestWithQUIC: a web server's summary lines cover the QUIC service it
// advertised. When both agree, the TLS lines stay as they are; when not,
// the weaker word wins and both are named.
func TestWithQUIC(t *testing.T) {
	protected := subject.Summary{Harvest: "protected (X25519MLKEM768)", Certificate: "post-quantum", Status: "PQC safe"}
	partly := subject.Summary{Harvest: "partly protected (offers X25519MLKEM768; still accepts older key exchange)", Certificate: "not post-quantum", Status: "not yet"}
	exposed := subject.Summary{Harvest: "exposed (no post-quantum key exchange)", Certificate: "not post-quantum", Status: "not yet"}
	unknown := subject.Summary{Harvest: "unknown (no TLS version was accepted)", Certificate: "unknown", Status: "unknown"}
	cases := []struct {
		name      string
		tls, quic subject.Summary
		want      subject.Summary
	}{
		{"both the same", partly, partly, partly},
		{"QUIC exposed", protected, exposed, subject.Summary{Harvest: "partly protected (TLS protected, QUIC exposed)", Certificate: "not post-quantum (TLS post-quantum, QUIC not post-quantum)", Status: "not yet (TLS PQC safe, QUIC not yet)"}},
		{"TLS exposed", exposed, partly, subject.Summary{Harvest: "partly protected (TLS exposed, QUIC partly protected)", Certificate: "not post-quantum", Status: "not yet"}},
		{"QUIC unknown", protected, unknown, subject.Summary{Harvest: "partly protected (TLS protected, QUIC unknown)", Certificate: "unknown (TLS post-quantum, QUIC unknown)", Status: "unknown (TLS PQC safe, QUIC unknown)"}},
		{"exposed and unknown", exposed, unknown, subject.Summary{Harvest: "exposed (TLS exposed, QUIC unknown)", Certificate: "unknown (TLS not post-quantum, QUIC unknown)", Status: "unknown (TLS not yet, QUIC unknown)"}},
	}
	for _, c := range cases {
		if got := tlsanswer.WithQUIC(c.tls, c.quic); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}
