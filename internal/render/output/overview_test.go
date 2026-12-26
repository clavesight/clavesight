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
		report.KeyExchange.TLS13GroupsPreference = tlsreport.PreferenceServer
		report.SignatureSchemes.TLS13 = schemes
		return report
	}
	// A server with TLS 1.2 only, which names no TLS 1.3 signature
	// schemes: the certificate it sent says what kind it has.
	old := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true}},
		Certificates: []tlsreport.CertificateReport{{PublicKey: certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}}}}
	unordered := build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{classical}, withTLS12)
	unordered.KeyExchange.TLS13GroupsPreference = ""
	cases := []struct {
		name                             string
		report                           *tlsreport.Report
		keyExchange, certificate, status string
	}{
		{"TLS 1.2 only", old, "No PQ", "Classical", "Key exchange not ready"},
		{"classical only", build([]tlsreport.GroupReport{classicalGroup}, []tlsreport.SchemeReport{classical}, tls13Only), "No PQ", "Classical", "Key exchange not ready"},
		{"hybrid with fallbacks, classical certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{classical}, withTLS12), "PQ with fallback", "Classical", "Ready"},
		{"classical first", build([]tlsreport.GroupReport{classicalGroup, hybrid}, []tlsreport.SchemeReport{classical}, withTLS12), "Classical preferred", "Classical", "Key exchange not ready"},
		{"the order is not known", unordered, "Unknown", "Classical", "Unknown"},
		{"hybrid with fallbacks, post-quantum certificate", build([]tlsreport.GroupReport{hybrid, classicalGroup}, []tlsreport.SchemeReport{post, classical}, withTLS12), "PQ with fallback", "PQ with fallback", "Ready"},
		{"nothing classical", build([]tlsreport.GroupReport{hybrid}, []tlsreport.SchemeReport{post}, tls13Only), "PQ only", "PQ", "Ready"},
	}
	for _, c := range cases {
		got := tlsanswer.Summarise(judgement.Trust{}, c.report)
		if !strings.HasPrefix(got.KeyExchange.String(), c.keyExchange) || got.Certificate.String() != c.certificate || got.Status.String() != c.status {
			t.Errorf("%s: got %q / %q / %q, want %q / %q / %q", c.name, got.KeyExchange.String(), got.Certificate.String(), got.Status.String(), c.keyExchange, c.certificate, c.status)
		}
	}
}

// asLine reads a summary line written as a report shows it.
func asLine(text string) judgement.Line {
	state, reason, _ := strings.Cut(text, " (")
	return judgement.Line{State: state, Reason: strings.TrimSuffix(reason, ")")}
}

// TestSummaryColours checks the HTML colours of the summary lines.
func TestSummaryColours(t *testing.T) {
	cases := map[string]string{
		"PQ only (X25519MLKEM768)":                `<span class="good">PQ only</span> (<span class="name">X25519MLKEM768</span>)`,
		"PQ with fallback (X25519MLKEM768; also)": `<span class="good">PQ with fallback</span> (<span class="name">X25519MLKEM768</span>; also)`,
		"Classical preferred (accepts)":           `<span class="fair">Classical preferred</span> (accepts)`,
		"No PQ (no post-quantum key exchange)":    `<span class="bad">No PQ</span> (no post-quantum key exchange)`,
		"PQ in all software (TLS ready)":          `<span class="good">PQ in all software</span> (TLS ready)`,
		"PQ in some software (TLS ready)":         `<span class="fair">PQ in some software</span> (TLS ready)`,
		"PQ":                                      `<span class="good">PQ</span>`,
		"PQ in some":                              `<span class="fair">PQ in some</span>`,
		"Classical":                               `<span class="fair">Classical</span>`,
		"Not checked":                             `Not checked`,
		"None found":                              `None found`,
		"Unknown":                                 `<span class="unknown">Unknown</span>`,
	}
	for in, want := range cases {
		if got := htmlText(summaryValue(asLine(in))); got != want {
			t.Errorf("htmlText(summaryValue(%q)) = %q, want %q", in, got, want)
		}
	}
}

// TestStatusColours: "Key exchange not ready" is as bad as the key exchange
// is.
func TestStatusColours(t *testing.T) {
	for _, c := range []struct{ keyExchange, status, want string }{
		{"No PQ (no post-quantum key exchange)", "Key exchange not ready", `<span class="bad">Key exchange not ready</span>`},
		{"Classical preferred (accepts)", "Key exchange not ready", `<span class="fair">Key exchange not ready</span>`},
		{"PQ in some software (TLS partly)", "Key exchange not ready", `<span class="fair">Key exchange not ready</span>`},
		{"PQ with fallback", "Certificate not ready", `<span class="fair">Certificate not ready</span>`},
		{"PQ with fallback", "Ready (certificate not checked)", `<span class="good">Ready</span> (certificate not checked)`},
		{"Unknown", "Unknown", `<span class="unknown">Unknown</span>`},
	} {
		if got := htmlText(statusValue(subject.Summary{KeyExchange: asLine(c.keyExchange), Status: asLine(c.status)})); got != c.want {
			t.Errorf("with %q: got %q, want %q", c.keyExchange, got, c.want)
		}
	}
}

// TestSummariseHost checks the summary lines for a machine, worked out
// from its readiness answers.
func TestSummariseHost(t *testing.T) {
	yes, partly, no, none := hostreport.ReadyYes, hostreport.ReadyPartly, hostreport.ReadyNo, hostreport.ReadyNone
	cases := []struct {
		name                string
		readiness           *hostreport.PQReadiness
		keyExchange, status string
	}{
		{"old report", nil, "Unknown", "Unknown"},
		{"nothing found", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, none, hostreport.AnswerSSH, none)}, "Unknown (no TLS, SSH or VPN software found)", "Unknown"},
		{"all ready, classical certificates", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, yes, hostreport.AnswerCertificate, no)},
			"PQ in all software (TLS ready, SSH ready, VPN none found)", "Ready"},
		{"all ready, no certificates", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, none, hostreport.AnswerCertificate, none)},
			"PQ in all software (TLS ready, SSH none found, VPN none found)", "Ready"},
		{"some ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, partly, hostreport.AnswerSSH, yes, hostreport.AnswerCertificate, partly)},
			"PQ in some software (TLS partly, SSH ready, VPN none found)", "Key exchange not ready"},
		{"VPN not ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, yes, hostreport.AnswerVPN, no, hostreport.AnswerCertificate, none)},
			"PQ in some software (TLS ready, SSH ready, VPN not ready)", "Key exchange not ready"},
		{"VPN ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, yes, hostreport.AnswerSSH, none, hostreport.AnswerVPN, yes, hostreport.AnswerCertificate, none)},
			"PQ in all software (TLS ready, SSH none found, VPN ready)", "Ready"},
		{"none ready", &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, no, hostreport.AnswerSSH, no, hostreport.AnswerCertificate, yes)},
			"No PQ (TLS not ready, SSH not ready, VPN none found)", "Key exchange not ready"},
	}
	for _, c := range cases {
		got := summariseHost(list.All(), &hostreport.Report{PQReadiness: c.readiness})
		if !strings.HasPrefix(got.KeyExchange.String(), c.keyExchange) || !strings.HasPrefix(got.Status.String(), c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.KeyExchange.String(), got.Status.String(), c.keyExchange, c.status)
		}
	}
}

// TestSummariseClients checks the summary lines of client reports: a
// client is "PQ only" if it offers nothing classical (an IKE client, if every
// proposal requires post-quantum), and otherwise its order decides.
func TestSummariseClients(t *testing.T) {
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}}
	classicalGroup := tlsreport.GroupReport{Name: "x25519", Type: "classical"}
	tls13 := []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}
	withTLS12 := []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}, {Version: "TLS 1.2", Supported: true}}
	post := tlsreport.SchemeReport{Primitives: []string{"ML-DSA-65"}}
	classical := tlsreport.SchemeReport{Primitives: []string{"ECDSA", "P-256"}}
	tlsCases := []struct {
		name                string
		report              *tlsreport.ClientReport
		keyExchange, status string
	}{
		{"nothing offered", &tlsreport.ClientReport{}, "Unknown", "Unknown"},
		{"classical only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{classicalGroup}, ProtocolVersions: tls13}, "No PQ", "Key exchange not ready"},
		{"hybrid only, TLS 1.3 only", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: tls13,
			SignatureSchemes: []tlsreport.SchemeReport{classical}}, "PQ only", "Ready"},
		{"hybrid, also TLS 1.2", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid}, ProtocolVersions: withTLS12,
			SignatureSchemes: []tlsreport.SchemeReport{post, classical}}, "PQ with fallback", "Ready"},
		{"hybrid and classical", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybrid, classicalGroup}, ProtocolVersions: tls13}, "PQ with fallback", "Ready"},
		{"classical first", &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{classicalGroup, hybrid}, ProtocolVersions: tls13}, "Classical preferred", "Key exchange not ready"},
	}
	for _, c := range tlsCases {
		got := clientSummary(list.All(), &netreport.Client{TLS: c.report})
		if !strings.HasPrefix(got.KeyExchange.String(), c.keyExchange) || !strings.HasPrefix(got.Status.String(), c.status) {
			t.Errorf("TLS %s: got %q / %q, want %q / %q", c.name, got.KeyExchange.String(), got.Status.String(), c.keyExchange, c.status)
		}
	}

	mlkem := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	curve := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	got := clientSummary(list.All(), &netreport.Client{SSH: &sshreport.ClientReport{KeyExchange: []sshreport.AlgorithmReport{mlkem, curve}}})
	if !strings.HasPrefix(got.KeyExchange.String(), "PQ with fallback") {
		t.Errorf("SSH client: got %q", got.KeyExchange.String())
	}

	kem := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	proposal := func(optional bool) ikereport.ClientProposal {
		return ikereport.ClientProposal{AdditionalKeyExchanges: []ikereport.AdditionalKeyExchange{{Round: 1, Optional: optional, Algorithms: []ikereport.AlgorithmReport{kem}}}}
	}
	ikeCases := []struct {
		name        string
		report      *ikereport.ClientReport
		keyExchange string
	}{
		{"required", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(false)}}, "PQ only (ML-KEM-768 required)"},
		{"optional", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(true)}}, "PQ with fallback"},
		{"one proposal without it", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{proposal(false), {}}}, "PQ with fallback"},
		{"first proposal without it", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{{}, proposal(false)}}, "Classical preferred"},
		{"none", &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{{}}}, "No PQ"},
		{"IKEv1", &ikereport.ClientReport{Version: "IKEv1"}, "No PQ (IKEv1"},
	}
	for _, c := range ikeCases {
		if got := clientSummary(list.All(), &netreport.Client{IKE: c.report}); !strings.HasPrefix(got.KeyExchange.String(), c.keyExchange) {
			t.Errorf("IKE %s: got %q, want %q", c.name, got.KeyExchange.String(), c.keyExchange)
		}
	}
}

// TestSummariseNoAnswer: a TLS report with no version accepted (a QUIC
// service that did not answer) is unknown, as in the readiness report,
// not "No PQ".
func TestSummariseNoAnswer(t *testing.T) {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3"}}}
	if got := tlsanswer.Summarise(judgement.Trust{}, report); got.KeyExchange.String() != "Unknown (no TLS version was accepted)" || got.Status.String() != "Unknown" {
		t.Errorf("got %+v", got)
	}
}

// Every protocol the summary line counts is named in its reason, so a
// reader can tell "none found" from "not looked for". They come from one
// list (Set.HarvestNowAnswers), so a protocol added there appears here.
func TestSummariseHostNamesEveryProtocol(t *testing.T) {
	got := summariseHost(list.All(), &hostreport.Report{PQReadiness: &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyYes, hostreport.AnswerSSH, hostreport.ReadyNone)}})
	for _, answer := range list.All().HarvestNowAnswers() {
		if !strings.Contains(got.KeyExchange.String(), answer.Label+" ") {
			t.Errorf("%q does not name %s", got.KeyExchange.String(), answer.Label)
		}
	}
	if names := list.All().HarvestNowAnswers(); len(names) < 3 || names[0].Protocol != "TLS" || names[1].Protocol != "SSH" {
		t.Errorf("the list starts %v", names)
	}
}
