package output

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestSummarise checks the two summary lines for the cases that matter:
// no post-quantum key exchange, a hybrid one next to classical fallbacks,
// and a server that accepts nothing classical.
func TestSummarise(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}}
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
	// A server with TLS 1.2 only, which names no TLS 1.3 signature
	// schemes: the certificate it sent says what kind it has.
	old := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}},
		Certificates: []tlsreport.CertificateReport{{PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}}}}
	cases := []struct {
		name                         string
		report                       *tlsreport.Report
		harvest, certificate, status string
	}{
		{"TLS 1.2 only", old, "exposed", "not post-quantum", "not yet"},
		{"classical only", build([]tlsreport.GroupReport{classicalGroup}, []tlsreport.SchemeReport{classical}, tls13Only), "exposed", "not post-quantum", "not yet"},
		{"hybrid with fallbacks, classical certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{classical}, withTLS12), "partly protected", "not post-quantum", "not yet"},
		{"hybrid with fallbacks, post-quantum certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{post, classical}, withTLS12), "partly protected", "post-quantum and older", "PQC capable"},
		{"nothing classical", build([]tlsreport.GroupReport{hybrid}, []tlsreport.SchemeReport{post}, tls13Only), "protected", "post-quantum", "PQC safe"},
	}
	for _, c := range cases {
		got := tlsanswer.Summarise(judgement.Trust{}, c.report)
		if !strings.HasPrefix(got.Harvest.String(), c.harvest) || got.Certificate.String() != c.certificate || got.Status.String() != c.status {
			t.Errorf("%s: got %q / %q / %q, want %q / %q / %q", c.name, got.Harvest.String(), got.Certificate.String(), got.Status.String(), c.harvest, c.certificate, c.status)
		}
	}
}

// asLine reads a summary line written as a report shows it.
func asLine(text string) judgement.Line {
	state, reason, _ := strings.Cut(text, " (")
	return judgement.Line{State: state, Reason: strings.TrimSuffix(reason, ")")}
}

// TestSummaryColours checks the HTML colours of the summary lines: "not yet"
// is amber when only the certificate is classical, and red when there is no
// post-quantum key exchange either.
func TestSummaryColours(t *testing.T) {
	cases := map[string]string{
		"protected (X25519MLKEM768)":                   `<span class="good">protected</span> (X25519MLKEM768)`,
		"partly protected (X25519MLKEM768; classical)": `<span class="fair">partly protected</span> (X25519MLKEM768; classical)`,
		"exposed (no post-quantum key exchange)":       `<span class="bad">exposed</span> (no post-quantum key exchange)`,
		"post-quantum":                                 `<span class="good">post-quantum</span>`,
		"not post-quantum":                             `<span class="fair">not post-quantum</span>`,
		"not checked":                                  `not checked`,
		"PQC capable (classical still accepted)":       `<span class="good">PQC capable</span> (classical still accepted)`,
		"unknown":                                      `<span class="unknown">unknown</span>`,
		"not assessed (the key is not checked)":        `not assessed (the key is not checked)`,
	}
	for in, want := range cases {
		if got := htmlText(summaryValue(asLine(in))); got != want {
			t.Errorf("htmlText(summaryValue(%q)) = %q, want %q", in, got, want)
		}
	}
}

// TestStatusColours checks that "not yet" overall is red only when recorded
// traffic is exposed.
func TestStatusColours(t *testing.T) {
	for harvest, want := range map[string]string{
		"exposed (no post-quantum key exchange)": `<span class="bad">not yet</span>`,
		"partly protected (X25519MLKEM768)":      `<span class="fair">not yet</span>`,
	} {
		if got := htmlText(statusValue(subject.Summary{Harvest: asLine(harvest), Status: asLine("not yet")})); got != want {
			t.Errorf("with %q: got %q, want %q", harvest, got, want)
		}
	}
}

// TestSummariseHost checks the summary lines for a machine, worked out
// from its readiness answers.
func TestSummariseHost(t *testing.T) {
	yes, partly, no, none := hostreport.ReadyYes, hostreport.ReadyPartly, hostreport.ReadyNo, hostreport.ReadyNone
	cases := []struct {
		name            string
		readiness       *hostreport.PQReadiness
		harvest, status string
	}{
		{"old report", nil, "unknown", "unknown"},
		{"nothing found", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, none, hostreport.AnswerSSH, none)}, "unknown (no TLS, SSH or VPN software found)", "unknown"},
		{"all ready, classical certificates", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, yes, hostreport.AnswerCertificate, no)},
			"protected (TLS ready, SSH ready, VPN none found)", "not yet"},
		{"all ready, no certificates", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, none, hostreport.AnswerCertificate, none)},
			"protected (TLS ready, SSH none found, VPN none found)", "PQC safe"},
		{"some ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, partly, hostreport.AnswerSSH, yes, hostreport.AnswerCertificate, partly)},
			"partly protected (TLS partly, SSH ready, VPN none found)", "PQC capable"},
		{"VPN not ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, yes, hostreport.AnswerVPN, no, hostreport.AnswerCertificate, none)},
			"partly protected (TLS ready, SSH ready, VPN not ready)", "PQC capable"},
		{"VPN ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, none, hostreport.AnswerVPN, yes, hostreport.AnswerCertificate, none)},
			"protected (TLS ready, SSH none found, VPN ready)", "PQC safe"},
		{"none ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, no, hostreport.AnswerSSH, no, hostreport.AnswerCertificate, yes)},
			"exposed (TLS not ready, SSH not ready, VPN none found)", "not yet"},
	}
	for _, c := range cases {
		got := summariseHost(list.All(), c.readiness)
		if !strings.HasPrefix(got.Harvest.String(), c.harvest) || !strings.HasPrefix(got.Status.String(), c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.Harvest.String(), got.Status.String(), c.harvest, c.status)
		}
	}
}

// TestSummariseClients checks the summary lines of client reports: a
// client protects its connections only if it offers nothing classical, and
// an IKE client's additional key exchange counts only if it is required.
func TestSummariseClients(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}}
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
		{"classical only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{classicalGroup}, ProtocolVersions: tls13}, "exposed", "not yet"},
		{"hybrid only, TLS 1.3 only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: tls13,
			SignatureSchemes: []tlsreport.SchemeReport{classical}}, "protected", "not yet"},
		{"hybrid, also TLS 1.2", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: withTLS12,
			SignatureSchemes: []tlsreport.SchemeReport{post, classical}}, "partly protected", "PQC capable"},
		{"hybrid and classical", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid, classicalGroup}, ProtocolVersions: tls13}, "partly protected", "not yet"},
	}
	for _, c := range tlsCases {
		got := clientSummary(list.All(), &netreport.Client{TLS: c.report})
		if !strings.HasPrefix(got.Harvest.String(), c.harvest) || !strings.HasPrefix(got.Status.String(), c.status) {
			t.Errorf("TLS %s: got %q / %q, want %q / %q", c.name, got.Harvest.String(), got.Status.String(), c.harvest, c.status)
		}
	}

	mlkem := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	curve := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	got := clientSummary(list.All(), &netreport.Client{SSH: &sshreport.ClientReport{KeyExchange: []sshreport.AlgorithmReport{mlkem, curve}}})
	if !strings.HasPrefix(got.Harvest.String(), "partly protected") {
		t.Errorf("SSH client: got %q", got.Harvest.String())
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
		if got := clientSummary(list.All(), &netreport.Client{IKE: c.report}); !strings.HasPrefix(got.Harvest.String(), c.harvest) {
			t.Errorf("IKE %s: got %q, want %q", c.name, got.Harvest.String(), c.harvest)
		}
	}
}

// TestSummariseNoAnswer: a TLS report with no version accepted (a QUIC
// service that did not answer) is unknown, as in the readiness report,
// not exposed.
func TestSummariseNoAnswer(t *testing.T) {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}}
	if got := tlsanswer.Summarise(judgement.Trust{}, report); got.Harvest.String() != "unknown (no TLS version was accepted)" || got.Status.String() != "unknown" {
		t.Errorf("got %+v", got)
	}
}

// Every protocol the summary line counts is named in its reason, so a
// reader can tell "none found" from "not looked for". They come from one
// list (Set.HarvestNowAnswers), so a protocol added there appears here.
func TestSummariseHostNamesEveryProtocol(t *testing.T) {
	got := summariseHost(list.All(), &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyYes, hostreport.AnswerSSH, hostreport.ReadyNone)})
	for _, answer := range list.All().HarvestNowAnswers() {
		if !strings.Contains(got.Harvest.String(), answer.Label+" ") {
			t.Errorf("%q does not name %s", got.Harvest.String(), answer.Label)
		}
	}
	if names := list.All().HarvestNowAnswers(); len(names) < 3 || names[0].Protocol != "TLS" || names[1].Protocol != "SSH" {
		t.Errorf("the list starts %v", names)
	}
}
