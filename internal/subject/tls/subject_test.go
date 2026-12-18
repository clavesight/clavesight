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
	protected := subject.Summary{Harvest: "protected (X25519MLKEM768)", Status: "PQC safe"}
	partly := subject.Summary{Harvest: "partly protected (X25519MLKEM768; classical key exchange still accepted)", Status: "not yet (certificate is classical)"}
	exposed := subject.Summary{Harvest: "exposed (no post-quantum key exchange)", Status: "not yet (no post-quantum key exchange)"}
	unknown := subject.Summary{Harvest: "unknown (no TLS version was accepted)", Status: "unknown"}
	cases := []struct {
		name      string
		tls, quic subject.Summary
		want      subject.Summary
	}{
		{"both the same", partly, partly, partly},
		{"QUIC exposed", protected, exposed, subject.Summary{Harvest: "partly protected (TLS protected, QUIC exposed)", Status: "not yet (TLS PQC safe, QUIC not yet)"}},
		{"TLS exposed", exposed, partly, subject.Summary{Harvest: "partly protected (TLS exposed, QUIC partly protected)", Status: "not yet (no post-quantum key exchange)"}},
		{"QUIC unknown", protected, unknown, subject.Summary{Harvest: "partly protected (TLS protected, QUIC unknown)", Status: "unknown (TLS PQC safe, QUIC unknown)"}},
		{"exposed and unknown", exposed, unknown, subject.Summary{Harvest: "exposed (TLS exposed, QUIC unknown)", Status: "unknown (TLS not yet, QUIC unknown)"}},
	}
	for _, c := range cases {
		if got := tlsanswer.WithQUIC(c.tls, c.quic); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}
