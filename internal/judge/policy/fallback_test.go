package policy

// Tests of the "classical-fallback" rules, and of what decides whether they
// apply (package subject, Fallback).

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// The groups the tests put in different orders.
var (
	hybridGroup    = tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}}
	classicalGroup = tlsreport.GroupReport{Name: "x25519", Primitives: []string{"X25519"}}
	weakGroup      = tlsreport.GroupReport{Name: "secp192r1 (P-192)", Primitives: []string{"P-192"}}
	draftGroup     = tlsreport.GroupReport{Name: "X25519Kyber768Draft00", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "Kyber-draft"}}
)

// fallbackReport is a server with these groups, TLS 1.2 and one of its suites.
func fallbackReport(preference string, groups ...tlsreport.GroupReport) *tlsreport.Report {
	return &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.2", Supported: true, Primitives: []string{"TLS-1.2"}}},
		KeyExchange:      tlsreport.KeyExchangeReport{TLS13Groups: groups, TLS13GroupsPreference: preference},
		CipherSuites: []tlsreport.CipherSuiteListing{{Version: "TLS 1.2", Suites: []tlsreport.CipherSuiteReport{
			{Name: "good", Primitives: []string{"ECDHE", "RSA", "AES-256", "GCM", "SHA-384"}},
			{Name: "transport", Primitives: []string{"RSA-key-transport", "RSA", "AES-256", "GCM", "SHA-384"}},
			{Name: "sha1", Primitives: []string{"ECDHE", "RSA", "AES-256", "CBC", "HMAC-SHA-1"}},
		}}},
	}
}

// TestClassicalFallback goes through the kinds of TLS 1.3 server.
func TestClassicalFallback(t *testing.T) {
	groups := func(list ...tlsreport.GroupReport) []tlsreport.GroupReport { return list }
	cases := []struct {
		name       string
		preference string
		groups     []tlsreport.GroupReport
		want       string // the verdict on the classical group, TLS 1.2 and its good suite
	}{
		{"prefers post-quantum", tlsreport.PreferenceServer, groups(hybridGroup, classicalGroup), NotPreferred},
		{"follows the client", tlsreport.PreferenceClient, groups(classicalGroup, hybridGroup), NotPreferred},
		{"prefers classical", tlsreport.PreferenceServer, groups(classicalGroup, hybridGroup), NonCompliant},
		{"has no post-quantum", tlsreport.PreferenceServer, groups(classicalGroup), NonCompliant},
		{"has only a draft", tlsreport.PreferenceServer, groups(draftGroup, classicalGroup), NonCompliant},
		{"a draft before the standard one", tlsreport.PreferenceServer, groups(draftGroup, hybridGroup, classicalGroup), NotPreferred},
		{"order not known", "", groups(hybridGroup, classicalGroup), NotJudged},
		{"nothing classical in TLS 1.3", "", groups(hybridGroup), NotPreferred},
	}
	for _, c := range cases {
		// A weak group fails whoever prefers what.
		v := judgeTLS(Default(list.All()), fallbackReport(c.preference, append(slices.Clone(c.groups), weakGroup)...))
		if c.name == "nothing classical in TLS 1.3" {
			v = judgeTLS(Default(list.All()), fallbackReport(c.preference, c.groups...))
		} else if got := v.Of(tlsreport.PartTLS13Group, weakGroup.Name).Classification; got != NonCompliant {
			t.Errorf("%s: P-192 is %s", c.name, got)
		}
		if slices.ContainsFunc(c.groups, func(g tlsreport.GroupReport) bool { return g.Name == classicalGroup.Name }) {
			if got := v.Of(tlsreport.PartTLS13Group, classicalGroup.Name).Classification; got != c.want {
				t.Errorf("%s: the classical group is %s, want %s", c.name, got, c.want)
			}
		}
		if got := v.Of(tlsreport.PartVersion, "TLS 1.2").Classification; got != c.want {
			t.Errorf("%s: TLS 1.2 is %s, want %s", c.name, got, c.want)
		}
		suite := func(name string) string {
			return v.Of(tlsreport.PartCipherSuite, tlsreport.CipherSuiteItem("TLS 1.2", name)).Classification
		}
		if got := suite("good"); got != c.want {
			t.Errorf("%s: the good suite is %s, want %s", c.name, got, c.want)
		}
		if suite("transport") != NonCompliant || suite("sha1") != NonCompliant {
			t.Errorf("%s: a weak suite passed: %s, %s", c.name, suite("transport"), suite("sha1"))
		}
		if listed := len(v.NotJudged) > 0; listed != (c.want == NotJudged) {
			t.Errorf("%s: could not be judged: %q", c.name, v.NotJudged)
		}
	}
}

// TestFallbackReason checks that the built-in rules give the reason that
// groups of findings are put together by.
func TestFallbackReason(t *testing.T) {
	for name, rule := range Default(list.All()).Uses[UseClassicalFallback] {
		if rule.Classification != NotPreferred || rule.Reason != FallbackReason {
			t.Errorf("%s: %+v", name, rule)
		}
	}
}

// TestSSHFallback: a client's list decides which SSH method is used, so
// the place of the post-quantum one in the server's does not matter. In a
// client's own list it does.
func TestSSHFallback(t *testing.T) {
	methods := []sshreport.AlgorithmReport{
		{Name: "curve25519-sha256", Primitives: []string{"X25519", "SHA-256"}},
		{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519", "SHA-256"}},
	}
	server := Default(list.All()).JudgeServer(&netreport.Server{SSH: &sshreport.Report{KeyExchange: methods}})
	if got := server.Subjects["ssh"].Of(sshreport.PartKeyExchange, "curve25519-sha256").Classification; got != NotPreferred {
		t.Errorf("a server's classical method is %s", got)
	}
	client := judgeClient(Default(list.All()), &netreport.Client{SSH: &sshreport.ClientReport{KeyExchange: methods}}, "ssh")
	if got := client.Of(sshreport.PartKeyExchange, "curve25519-sha256").Classification; got != NonCompliant {
		t.Errorf("a client that lists classical first: %s", got)
	}
}

// TestClientFallbackNeedsTLS13: an ML-KEM group is of no use to a client that
// does not offer TLS 1.3, so its classical group is then no fallback.
func TestClientFallbackNeedsTLS13(t *testing.T) {
	for version, want := range map[string]string{"TLS 1.3": NotPreferred, "TLS 1.2": NonCompliant} {
		client := &netreport.Client{TLS: &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{hybridGroup, classicalGroup},
			ProtocolVersions: []tlsreport.VersionReport{{Version: version, Supported: true, Primitives: []string{strings.Replace(version, " ", "-", 1)}}}}}
		if got := judgeClient(Default(list.All()), client, "tls").Of(tlsreport.PartGroup, "x25519").Classification; got != want {
			t.Errorf("%s: x25519 is %s, want %s", version, got, want)
		}
	}
}

// TestFileOverrulesFallback: a policy file can refuse fallback for one
// primitive, by a rule for the use or by a more general one, which the
// built-in rule for the use must not undo.
func TestFileOverrulesFallback(t *testing.T) {
	const ban = `{"X25519": {"classification": "non-compliant", "reason": "ours"}}`
	for _, rules := range []string{
		`"primitives": ` + ban,
		`"uses": {"key-exchange": ` + ban + `}`,
		`"uses": {"classical-fallback": ` + ban + `}`,
	} {
		file, err := parse([]byte(`{"name": "strict", "extends": "standard", `+rules+`}`), list.All())
		if err != nil {
			t.Fatal(err)
		}
		v := judgeTLS(Default(list.All()).with(file), fallbackReport(tlsreport.PreferenceClient, hybridGroup, classicalGroup))
		got := v.Of(tlsreport.PartTLS13Group, classicalGroup.Name)
		if got.Classification != NonCompliant || !strings.Contains(got.Reason(), "ours") {
			t.Errorf("%s: %+v", rules, got)
		}
		if got := v.Of(tlsreport.PartTLS13Group, hybridGroup.Name).Classification; got != Compliant {
			t.Errorf("%s: the hybrid is %s", rules, got)
		}
		if got := v.Of(tlsreport.PartVersion, "TLS 1.2").Classification; got != NotPreferred {
			t.Errorf("%s: TLS 1.2 is %s", rules, got)
		}
	}
}
