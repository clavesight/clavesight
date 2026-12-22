package tls

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestSummaryIsOfOneService: the HTTP/3 service that a web server advertises has
// lines of its own, and changes nothing in the web server's.
func TestSummaryIsOfOneService(t *testing.T) {
	hybrid := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}}
	hybrid.KeyExchange.TLS13Groups = []tlsreport.GroupReport{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}}
	report := &netreport.Server{TLS: hybrid,
		QUICScan: &netreport.Server{TLS: &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}}}}
	if got := (Subject{}).Summary(report); got.KeyExchange.State != judgement.PQOnly || got.Status.State != judgement.Ready {
		t.Errorf("the web server: %+v", got)
	}
	if got := (Subject{}).Summary(report.QUICScan); got.KeyExchange.State != judgement.Unknown {
		t.Errorf("its HTTP/3 service: %+v", got)
	}
}
