package output

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestSummarise checks the two summary lines for the cases that matter:
// no post-quantum key exchange, a hybrid one next to classical fallbacks,
// and a server that accepts nothing classical.
func TestSummarise(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)"}
	classicalGroup := tlsreport.GroupReport{Name: "x25519", Type: "classical"}
	post := tlsreport.SchemeReport{Primitives: []string{"ML-DSA-65"}}
	classical := tlsreport.SchemeReport{Primitives: []string{"ECDSA", "P-256"}}
	tls13Only := []tlsreport.VersionReport{{Version: "TLS 1.2"}, {Version: "TLS 1.3", Supported: true}}
	withTLS12 := []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}, {Version: "TLS 1.3", Supported: true}}

	build := func(groups []tlsreport.GroupReport, schemes []tlsreport.SchemeReport, versions []tlsreport.VersionReport) *tlsreport.Report {
		report := &tlsreport.Report{ProtocolVersions: versions}
		report.KeyExchange.TLS13Groups = groups
		report.SignatureSchemes.TLS13 = schemes
		return report
	}
	cases := []struct {
		name            string
		report          *tlsreport.Report
		harvest, status string
	}{
		{"classical only", build([]tlsreport.GroupReport{classicalGroup}, []tlsreport.SchemeReport{classical}, tls13Only), "exposed", "not yet"},
		{"hybrid with fallbacks, classical certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{classical}, withTLS12), "partly protected", "not yet (certificate is classical)"},
		{"hybrid with fallbacks, post-quantum certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{post, classical}, withTLS12), "partly protected", "PQC capable"},
		{"nothing classical", build([]tlsreport.GroupReport{hybrid}, []tlsreport.SchemeReport{post}, tls13Only), "protected", "PQC safe"},
	}
	for _, c := range cases {
		got := summarise(c.report)
		if !strings.HasPrefix(got.harvest, c.harvest) || !strings.HasPrefix(got.status, c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.harvest, got.status, c.harvest, c.status)
		}
	}
}

// TestSummaryColours checks the HTML colours of the summary lines: "not yet"
// is amber when only the certificate is classical, and red when there is no
// post-quantum key exchange either.
func TestSummaryColours(t *testing.T) {
	cases := map[string]string{
		"protected (X25519MLKEM768)":                   `<span class="good">protected</span> (X25519MLKEM768)`,
		"partly protected (X25519MLKEM768; classical)": `<span class="fair">partly protected</span> (X25519MLKEM768; classical)`,
		"exposed (no post-quantum key exchange)":       `<span class="bad">exposed</span> (no post-quantum key exchange)`,
		"not yet (certificate is classical)":           `<span class="fair">not yet</span> (certificate is classical)`,
		"not yet (no post-quantum key exchange)":       `<span class="bad">not yet</span> (no post-quantum key exchange)`,
		"PQC capable (classical still accepted)":       `<span class="good">PQC capable</span> (classical still accepted)`,
		"unknown":                                      `<span class="unknown">unknown</span>`,
		"not assessed (the key is not checked)":        `not assessed (the key is not checked)`,
	}
	for in, want := range cases {
		if got := htmlText(summaryValue(in)); got != want {
			t.Errorf("htmlText(summaryValue(%q)) = %q, want %q", in, got, want)
		}
	}
}

// TestSummariseSSH checks the summary lines of an SSH report: no
// post-quantum key exchange, a hybrid one with classical ones as well, and
// a hybrid one on its own. The host keys decide the second line.
func TestSummariseSSH(t *testing.T) {
	hybrid := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	classical := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	hostKey := sshreport.AlgorithmReport{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}
	cases := []struct {
		name            string
		kex             []sshreport.AlgorithmReport
		harvest, status string
	}{
		{"classical only", []sshreport.AlgorithmReport{classical}, "exposed", "not yet (no post-quantum"},
		{"hybrid and classical", []sshreport.AlgorithmReport{hybrid, classical}, "partly protected", "not yet (host key is classical)"},
		{"hybrid only", []sshreport.AlgorithmReport{hybrid}, "protected", "not yet (host key is classical)"},
		{"nothing read", nil, "unknown", "unknown"},
	}
	for _, c := range cases {
		got := summariseSSH(&sshreport.Report{KeyExchange: c.kex, HostKeyAlgorithms: []sshreport.AlgorithmReport{hostKey}})
		if !strings.HasPrefix(got.harvest, c.harvest) || !strings.HasPrefix(got.status, c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.harvest, got.status, c.harvest, c.status)
		}
	}
}

// TestSummariseIKE checks the summary lines of an IKE report. A post-quantum
// exchange is never called "protected", because the scan cannot tell whether
// the server requires it.
func TestSummariseIKE(t *testing.T) {
	pq := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	cases := []struct {
		name            string
		report          *ikereport.Report
		harvest, status string
	}{
		{"post-quantum accepted", &ikereport.Report{IKEv2Supported: true, PostQuantumKeyExchange: []ikereport.AlgorithmReport{pq}}, "partly protected", "not assessed"},
		{"IKEv2 without it", &ikereport.Report{IKEv2Supported: true}, "exposed", "not yet (no post-quantum"},
		{"IKEv1 only", &ikereport.Report{IKEv1Detected: true}, "exposed", "not yet (no post-quantum"},
		{"no answer", &ikereport.Report{}, "unknown", "unknown"},
	}
	for _, c := range cases {
		got := summariseIKE(c.report)
		if !strings.HasPrefix(got.harvest, c.harvest) || !strings.HasPrefix(got.status, c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.harvest, got.status, c.harvest, c.status)
		}
	}
}

// TestSummariseHost checks the two summary lines for a machine, worked out
// from its readiness answers.
func TestSummariseHost(t *testing.T) {
	yes, partly, no, none := hostreport.ReadyYes, hostreport.ReadyPartly, hostreport.ReadyNo, hostreport.ReadyNone
	cases := []struct {
		name            string
		readiness       *hostreport.PQReadiness
		harvest, status string
	}{
		{"old report", nil, "unknown", "unknown"},
		{"nothing found", &hostreport.PQReadiness{TLS: none, SSH: none}, "unknown (no TLS, SSH or VPN software found)", "unknown"},
		{"all ready, classical certificates", &hostreport.PQReadiness{TLS: yes, SSH: yes, Certificates: no},
			"protected (TLS ready, SSH ready)", "not yet (certificates are classical)"},
		{"all ready, no certificates", &hostreport.PQReadiness{TLS: yes, SSH: none, Certificates: none},
			"protected (TLS ready)", "PQC safe"},
		{"some ready", &hostreport.PQReadiness{TLS: partly, SSH: yes, Certificates: partly},
			"partly protected (TLS partly, SSH ready)", "PQC capable"},
		{"VPN not ready", &hostreport.PQReadiness{TLS: yes, SSH: yes, VPN: no, Certificates: none},
			"partly protected (TLS ready, SSH ready, VPN not ready)", "PQC capable"},
		{"VPN ready", &hostreport.PQReadiness{TLS: yes, SSH: none, VPN: yes, Certificates: none},
			"protected (TLS ready, VPN ready)", "PQC safe"},
		{"none ready", &hostreport.PQReadiness{TLS: no, SSH: no, Certificates: yes},
			"exposed (TLS not ready, SSH not ready)", "not yet (no post-quantum key exchange)"},
	}
	for _, c := range cases {
		got := summariseHost(c.readiness)
		if !strings.HasPrefix(got.harvest, c.harvest) || !strings.HasPrefix(got.status, c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.harvest, got.status, c.harvest, c.status)
		}
	}
}

// TestSummariseClients checks the summary lines of client reports: a
// client protects its connections only if it offers nothing classical, and
// an IKE client's additional key exchange counts only if it is required.
func TestSummariseClients(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)"}
	classicalGroup := tlsreport.GroupReport{Name: "x25519", Type: "classical"}
	tls13 := []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}
	withTLS12 := []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}, {Version: "TLS 1.2", Supported: true}}
	post := tlsreport.SchemeReport{Primitives: []string{"ML-DSA-65"}}
	classical := tlsreport.SchemeReport{Primitives: []string{"ECDSA", "P-256"}}
	tlsCases := []struct {
		name            string
		report          *tlsreport.ClientReport
		harvest, status string
	}{
		{"nothing offered", &tlsreport.ClientReport{}, "unknown", "unknown"},
		{"classical only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{classicalGroup}, ProtocolVersions: tls13}, "exposed", "not yet (no post-quantum"},
		{"hybrid only, TLS 1.3 only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: tls13,
			SignatureSchemes: []tlsreport.SchemeReport{classical}}, "protected", "not yet (only classical certificates accepted)"},
		{"hybrid, also TLS 1.2", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: withTLS12,
			SignatureSchemes: []tlsreport.SchemeReport{post, classical}}, "partly protected", "PQC capable"},
		{"hybrid and classical", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid, classicalGroup}, ProtocolVersions: tls13}, "partly protected", "not yet"},
	}
	for _, c := range tlsCases {
		got := summariseTLSClient(c.report)
		if !strings.HasPrefix(got.harvest, c.harvest) || !strings.HasPrefix(got.status, c.status) {
			t.Errorf("TLS %s: got %q / %q, want %q / %q", c.name, got.harvest, got.status, c.harvest, c.status)
		}
	}

	mlkem := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	curve := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	got := summariseSSHClient(&sshreport.ClientReport{KeyExchange: []sshreport.AlgorithmReport{mlkem, curve}})
	if !strings.HasPrefix(got.harvest, "partly protected") {
		t.Errorf("SSH client: got %q", got.harvest)
	}

	kem := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	proposal := func(optional bool) ikereport.ClientProposal {
		return ikereport.ClientProposal{AdditionalKeyExchanges: []ikereport.AdditionalKeyExchange{{Round: 1, Optional: optional, Algorithms: []ikereport.AlgorithmReport{kem}}}}
	}
	ikeCases := []struct {
		name    string
		report  *ikereport.ClientReport
		harvest string
	}{
		{"required", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(false)}}, "protected (ML-KEM-768)"},
		{"optional", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(true)}}, "partly protected"},
		{"one proposal without it", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(false), {}}}, "partly protected"},
		{"none", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{{}}}, "exposed"},
		{"IKEv1", &ikereport.ClientReport{Version: "IKEv1"}, "exposed (IKEv1"},
	}
	for _, c := range ikeCases {
		if got := summariseIKEClient(c.report); !strings.HasPrefix(got.harvest, c.harvest) {
			t.Errorf("IKE %s: got %q, want %q", c.name, got.harvest, c.harvest)
		}
	}
}

// TestWithQUIC: a web server's summary lines cover the QUIC service it
// advertised. When both agree, the TLS lines stay as they are; when not,
// the weaker word wins and both are named.
func TestWithQUIC(t *testing.T) {
	protected := overview{"protected (X25519MLKEM768)", "PQC safe"}
	partly := overview{"partly protected (X25519MLKEM768; classical key exchange still accepted)", "not yet (certificate is classical)"}
	exposed := overview{"exposed (no post-quantum key exchange)", "not yet (no post-quantum key exchange)"}
	unknown := overview{"unknown (no TLS version was accepted)", "unknown"}
	cases := []struct {
		name      string
		tls, quic overview
		want      overview
	}{
		{"both the same", partly, partly, partly},
		{"QUIC exposed", protected, exposed, overview{"partly protected (TLS protected, QUIC exposed)", "not yet (TLS PQC safe, QUIC not yet)"}},
		{"TLS exposed", exposed, partly, overview{"partly protected (TLS exposed, QUIC partly protected)", "not yet (no post-quantum key exchange)"}},
		{"QUIC unknown", protected, unknown, overview{"partly protected (TLS protected, QUIC unknown)", "unknown (TLS PQC safe, QUIC unknown)"}},
		{"exposed and unknown", exposed, unknown, overview{"exposed (TLS exposed, QUIC unknown)", "unknown (TLS not yet, QUIC unknown)"}},
	}
	for _, c := range cases {
		if got := withQUIC(c.tls, c.quic); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

// TestSummariseNoAnswer: a TLS report with no version accepted (a QUIC
// service that did not answer) is unknown, as in the readiness report,
// not exposed.
func TestSummariseNoAnswer(t *testing.T) {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}}
	if got := summarise(report); got.harvest != "unknown (no TLS version was accepted)" || got.status != "unknown" {
		t.Errorf("got %+v", got)
	}
}
