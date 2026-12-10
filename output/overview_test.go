package output

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// TestSummarise checks the two summary lines for the cases that matter:
// no post-quantum key exchange, a hybrid one next to classical fallbacks,
// and a server that accepts nothing classical.
func TestSummarise(t *testing.T) {
	hybrid := tlsscan.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)"}
	classicalGroup := tlsscan.GroupReport{Name: "x25519", Type: "classical"}
	post := tlsscan.SchemeReport{Primitives: []string{"ML-DSA-65"}}
	classical := tlsscan.SchemeReport{Primitives: []string{"ECDSA", "P-256"}}
	tls13Only := []tlsscan.VersionReport{{Version: "TLS 1.2"}, {Version: "TLS 1.3", Supported: true}}
	withTLS12 := []tlsscan.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: true}}

	build := func(groups []tlsscan.GroupReport, schemes []tlsscan.SchemeReport, versions []tlsscan.VersionReport) *tlsscan.Report {
		report := &tlsscan.Report{ProtocolVersions: versions}
		report.KeyExchange.TLS13Groups = groups
		report.SignatureSchemes.TLS13 = schemes
		return report
	}
	cases := []struct {
		name            string
		report          *tlsscan.Report
		harvest, status string
	}{
		{"classical only", build([]tlsscan.GroupReport{classicalGroup}, []tlsscan.SchemeReport{classical}, tls13Only), "exposed", "not yet"},
		{"hybrid with fallbacks, classical certificate", build([]tlsscan.GroupReport{hybrid, classicalGroup}, []tlsscan.SchemeReport{classical}, withTLS12), "partly protected", "not yet (certificate is classical)"},
		{"hybrid with fallbacks, post-quantum certificate", build([]tlsscan.GroupReport{hybrid, classicalGroup}, []tlsscan.SchemeReport{post, classical}, withTLS12), "partly protected", "PQC capable"},
		{"nothing classical", build([]tlsscan.GroupReport{hybrid}, []tlsscan.SchemeReport{post}, tls13Only), "protected", "PQC safe"},
	}
	for _, c := range cases {
		got := summarise(c.report)
		if !strings.HasPrefix(got.harvest, c.harvest) || !strings.HasPrefix(got.status, c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.harvest, got.status, c.harvest, c.status)
		}
	}
}
