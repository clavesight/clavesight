package cryptopolicy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/cryptopolicy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

var (
	hybrid      = settingreport.Algorithm{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}
	classical   = settingreport.Algorithm{Name: "x25519", Primitives: []string{"X25519"}}
	sshHybrid   = settingreport.Algorithm{Name: "mlkem768x25519-sha256", Primitives: []string{"X25519", "ML-KEM-768"}}
	sshOld      = settingreport.Algorithm{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	tls12       = settingreport.Algorithm{Name: "TLS 1.2", Primitives: []string{"TLS-1.2"}}
	kerberosNew = settingreport.Algorithm{Name: "aes256-cts-hmac-sha384-192", Primitives: []string{"AES-256", "HMAC-SHA-384"}}
	kerberosOld = settingreport.Algorithm{Name: "aes256-cts-hmac-sha1-96", Primitives: []string{"AES-256", "HMAC-SHA-1"}}
	tls13       = settingreport.Algorithm{Name: "TLS 1.3", Primitives: []string{"TLS-1.3"}}
)

// TestFallbackInACryptoPolicy: classical key exchange, and TLS 1.2, pass where
// whoever prefers post-quantum gets it. The order decides, except in an SSH
// server's list, where the client's does.
func TestFallbackInACryptoPolicy(t *testing.T) {
	type algorithms = []settingreport.Algorithm
	const pass, fail = judgement.NotPreferred, judgement.NonCompliant
	for name, c := range map[string]struct {
		policy  cryptopolicyreport.Policy
		machine string // the machine's TLS answer, "" for none
		part    string
		item    string
		want    string
	}{
		"TLS groups, post-quantum first": {cryptopolicyreport.Policy{TLSGroups: algorithms{hybrid, classical}}, "", cryptopolicyreport.PartPolicyTLSGroup, "x25519", pass},
		"TLS groups, classical first":    {cryptopolicyreport.Policy{TLSGroups: algorithms{classical, hybrid}}, "", cryptopolicyreport.PartPolicyTLSGroup, "x25519", fail},
		"SSH server, classical first":    {cryptopolicyreport.Policy{SSHServerKeyExchange: algorithms{sshOld, sshHybrid}}, "", cryptopolicyreport.PartPolicySSHKex, "curve25519-sha256", pass},
		"SSH server, classical only":     {cryptopolicyreport.Policy{SSHServerKeyExchange: algorithms{sshOld}}, "", cryptopolicyreport.PartPolicySSHKex, "curve25519-sha256", fail},
		"SSH client, classical first":    {cryptopolicyreport.Policy{SSHClientKeyExchange: algorithms{sshOld, sshHybrid}}, "", cryptopolicyreport.PartPolicySSHClientKex, "curve25519-sha256", fail},
		// TLS 1.2 goes by the groups, or by the software if there are none.
		"TLS 1.2, post-quantum first": {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12, tls13}, TLSGroups: algorithms{hybrid, classical}}, hostreport.ReadyNo, cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", pass},
		"TLS 1.2, classical first":    {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12, tls13}, TLSGroups: algorithms{classical, hybrid}}, hostreport.ReadyYes, cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", fail},
		"TLS 1.2, ready software":     {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12, tls13}}, hostreport.ReadyYes, cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", pass},
		"TLS 1.2, old software":       {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12, tls13}}, hostreport.ReadyNo, cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", fail},
		"TLS 1.2, TLS 1.3 left out":   {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12}, TLSGroups: algorithms{hybrid, classical}}, hostreport.ReadyYes, cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", fail},
		"its groups":                  {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12}, TLSGroups: algorithms{hybrid, classical}}, hostreport.ReadyYes, cryptopolicyreport.PartPolicyTLSGroup, "x25519", fail},
		"but SSH is as before":        {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12}, SSHServerKeyExchange: algorithms{sshOld, sshHybrid}}, "", cryptopolicyreport.PartPolicySSHKex, "curve25519-sha256", pass},
		"TLS 1.2, unknown software":   {cryptopolicyreport.Policy{TLSVersions: algorithms{tls12, tls13}}, "", cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", judgement.NotJudged},
	} {
		report := &hostreport.Report{CryptoPolicy: &c.policy}
		if c.machine != "" {
			report.PQReadiness = &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, c.machine)}
		}
		verdicts := policy.Default(list.All()).JudgeHost(report)
		if got := verdicts.Of(c.part, c.item); got.Classification != c.want {
			t.Errorf("%s: %s (%s), want %s", name, got.Classification, got.Reason(), c.want)
		}
	}
	// A signature scheme is never a fallback, whatever is beside it.
	report := &hostreport.Report{CryptoPolicy: &cryptopolicyreport.Policy{TLSGroups: algorithms{hybrid},
		TLSSignatureSchemes: algorithms{{Name: "ecdsa", Primitives: []string{"ECDSA", "P-256"}}, {Name: "old", Primitives: []string{"X25519", "ML-KEM-768"}}}}}
	p := policy.Default(list.All())
	for _, scheme := range report.CryptoPolicy.TLSSignatureSchemes {
		want := p.ClassifyAs(subject.ProtocolTLS, subject.UseEndEntity, scheme.Name, scheme.Primitives)
		if got := p.JudgeHost(report).Of(cryptopolicyreport.PartPolicyTLSScheme, scheme.Name); got.Reason() != want.Reason() {
			t.Errorf("%s: %q, want %q", scheme.Name, got.Reason(), want.Reason())
		}
	}
}

// Kerberos's types are judged by their cipher and checksum, whatever TLS has.
func TestKerberosTypes(t *testing.T) {
	report := &hostreport.Report{CryptoPolicy: &cryptopolicyreport.Policy{KerberosTypes: []settingreport.Algorithm{kerberosNew, kerberosOld}}}
	verdicts := policy.Default(list.All()).JudgeHost(report)
	for name, want := range map[string]string{kerberosNew.Name: judgement.Compliant, kerberosOld.Name: judgement.NonCompliant} {
		if got := verdicts.Of(cryptopolicyreport.PartPolicyKerberosType, name); got.Classification != want {
			t.Errorf("%s: %s (%s), want %s", name, got.Classification, got.Reason(), want)
		}
	}
}

// Images with the same types share a component, and one whose Kerberos does not follow the
// policy has none.
func TestKerberosInImages(t *testing.T) {
	of := func(layer string, types ...settingreport.Algorithm) cryptopolicyreport.InContainers {
		return cryptopolicyreport.InContainers{Path: layer + cryptopolicyreport.StateFile, Policy: &cryptopolicyreport.Policy{Name: "DEFAULT", KerberosTypes: types}}
	}
	report := &hostreport.Report{ContainerCryptoPolicies: []cryptopolicyreport.InContainers{of("/one", kerberosNew), of("/two", kerberosNew), of("/none")},
		ReadinessFacts: &hostreport.ReadinessFacts{Images: []hostreport.ContainerImage{
			{Name: "image one", Layers: []string{"/one"}}, {Name: "image two", Layers: []string{"/two"}}, {Name: "image none", Layers: []string{"/none"}}}}}
	r := &recorder{}
	cryptopolicy.Subject{}.AddToCBOM(report, r)
	if len(r.added) != 1 || r.added[0].Name != "Kerberos (allowed by crypto policy DEFAULT in image one, image two)" {
		t.Errorf("got %+v", r.added)
	}
}

// recorder keeps the protocols a subject adds to a CBOM.
type recorder struct {
	subject.CBOM
	added []subject.ProtocolComponent
}

func (r *recorder) AddProtocol(p subject.ProtocolComponent) { r.added = append(r.added, p) }

// TestCryptoPolicyInTheCBOM: SSH is left out if the policy says nothing of it,
// and unset groups are explained.
func TestCryptoPolicyInTheCBOM(t *testing.T) {
	const note = "not set by the policy"
	for name, c := range map[string]struct {
		policy cryptopolicyreport.Policy
		names  []string
		noted  bool
	}{
		"TLS only": {cryptopolicyreport.Policy{Name: "DEFAULT", TLSVersions: []settingreport.Algorithm{tls12}, TLSGroupsNote: note},
			[]string{"TLS 1.2 (allowed by crypto policy DEFAULT)"}, true},
		"both": {cryptopolicyreport.Policy{Name: "DEFAULT", TLSVersions: []settingreport.Algorithm{tls12}, TLSGroups: []settingreport.Algorithm{hybrid}, SSHServerKeyExchange: []settingreport.Algorithm{sshOld}},
			[]string{"TLS 1.2 (allowed by crypto policy DEFAULT)", "SSH server (allowed by crypto policy DEFAULT)"}, false},
		"Kerberos": {cryptopolicyreport.Policy{Name: "DEFAULT", KerberosTypes: []settingreport.Algorithm{kerberosNew}},
			[]string{"Kerberos (allowed by crypto policy DEFAULT)"}, false},
	} {
		r := &recorder{}
		cryptopolicy.Subject{}.AddToCBOM(&hostreport.Report{CryptoPolicy: &c.policy}, r)
		names, noted := []string{}, false
		for _, p := range r.added {
			names = append(names, p.Name)
			noted = noted || slices.ContainsFunc(p.Properties, func(p subject.Property) bool { return p.Name == "clavesight:note" && strings.Contains(p.Value, note) })
		}
		if !slices.Equal(names, c.names) || noted != c.noted {
			t.Errorf("%s: %q, noted %v", name, names, noted)
		}
	}
}
