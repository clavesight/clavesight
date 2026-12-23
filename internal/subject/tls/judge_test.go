package tls

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// refusing is a policy that fails the items named, for the reason of their
// first primitive, and passes the rest.
type refusing []string

func (r refusing) Classify(protocol, name string, primitives []string) judgement.Verdict {
	return r.ClassifyAs(protocol, "", name, primitives)
}

func (r refusing) ClassifyAs(_, _, name string, _ []string) judgement.Verdict {
	if slices.Contains(r, name) {
		return judgement.Verdict{Classification: judgement.NonCompliant}
	}
	return judgement.Verdict{Classification: judgement.Compliant}
}

// notes takes down the findings: judged as "part item classification", and
// noted as "category name".
type notes struct{ judged, noted, lines []string }

func (n *notes) Judge(part, item string, v judgement.Verdict) {
	n.judged = append(n.judged, part+" "+item+" "+v.Classification)
}
func (n *notes) Note(category, name string, _ judgement.Verdict) {
	n.noted = append(n.noted, category+" "+name)
}
func (n *notes) NoteLine(_, _, line string) { n.lines = append(n.lines, line) }

func judged(report *tlsreport.Report, c subject.Classifier) *notes {
	n := &notes{}
	JudgeWith(report, subject.IsFallback, c, n)
	return n
}

func TestCertificatesAreNamed(t *testing.T) {
	const long = "0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		subject string
		names   []string
		print   string
		want    string
	}{
		{"CN=web", []string{"a.example"}, long, "CN=web"},
		{"", []string{"a.example", "b.example"}, long, "for a.example"},
		{"", nil, long, "with SHA-256 0123456789abcdef..."},
		{"", nil, long[:16], "(no name)"},
		{"", nil, "", "(no name)"},
	} {
		if got := certificateName(c.subject, c.names, c.print); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

// Each certificate above the server's own is judged as what it is, and said to
// be from the trust store if the server did not send it.
func TestChainFindings(t *testing.T) {
	key := certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}
	report := &tlsreport.Report{Certificates: []tlsreport.CertificateReport{{
		Subject: "CN=web", Issuer: "CN=middle", PublicKey: key, SignatureAlgorithm: "SHA256-RSA", SHA256Fingerprint: "one",
		Chain: []tlsreport.ChainCertReport{
			{Subject: "CN=middle", Issuer: "CN=top", PublicKey: key, SignatureAlgorithm: "SHA256-RSA", SHA256Fingerprint: "two"},
			{Subject: "CN=top", Issuer: "CN=top", PublicKey: key, SignatureAlgorithm: "SHA256-RSA", SHA256Fingerprint: "three", FromTrustStore: true},
		},
	}}}
	n := judged(report, refusing{})
	all := strings.Join(n.noted, "\n")
	for _, want := range []string{" in intermediate CA certificate CN=middle\n", " on intermediate CA certificate CN=middle\n", " in root CA certificate CN=top (from the scanning machine's trust store)"} {
		if !strings.Contains(all+"\n", want) {
			t.Errorf("%q is not in:\n%s", want, all)
		}
	}
	// A root is trusted for being in the store, not for signing itself.
	if strings.Contains(all, " on root CA") || strings.Contains(all, "CN=middle (from") {
		t.Errorf("got:\n%s", all)
	}
}

func TestDHEGroupIsJudged(t *testing.T) {
	report := &tlsreport.Report{}
	report.KeyExchange.LegacyDHEGroups = []tlsreport.DHEGroupReport{{Bits: 1024}}
	n := judged(report, refusing{"1024-bit prime"})
	want := tlsreport.PartDHEGroup + " " + tlsreport.DHEGroupItem(1024) + " " + judgement.NonCompliant
	if !slices.Contains(n.judged, want) {
		t.Errorf("got %q, want %q", n.judged, want)
	}
}

// A server that puts a classical group above a post-quantum one, in an order
// it enforces, is said to: unless the policy fails the post-quantum one.
func TestClassicalPreferredIsNoted(t *testing.T) {
	classical, other := tlsreport.GroupReport{Name: "x25519", Primitives: []string{"X25519"}}, tlsreport.GroupReport{Name: "secp256r1", Primitives: []string{"P-256"}}
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Type: "hybrid post-quantum (ML-KEM + elliptic curve)", Primitives: []string{"X25519", "ML-KEM-768"}}
	for _, c := range []struct {
		name       string
		preference string
		groups     []tlsreport.GroupReport
		policy     refusing
		noted      bool
	}{
		{"classical first", tlsreport.PreferenceServer, []tlsreport.GroupReport{classical, other, hybrid}, nil, true},
		{"the client's order", tlsreport.PreferenceClient, []tlsreport.GroupReport{classical, hybrid}, nil, false},
		{"post-quantum first", tlsreport.PreferenceServer, []tlsreport.GroupReport{hybrid, classical}, nil, false},
		{"classical only", tlsreport.PreferenceServer, []tlsreport.GroupReport{classical, other}, nil, false},
		{"none", tlsreport.PreferenceServer, nil, nil, false},
		{"failed by the policy", tlsreport.PreferenceServer, []tlsreport.GroupReport{classical, hybrid}, refusing{"X25519MLKEM768"}, false},
	} {
		report := &tlsreport.Report{KeyExchange: tlsreport.KeyExchangeReport{TLS13Groups: c.groups, TLS13GroupsPreference: c.preference}}
		n := judged(report, c.policy)
		if (len(n.lines) == 1) != c.noted {
			t.Errorf("%s: %q", c.name, n.lines)
		}
		if c.noted && len(n.lines) == 1 && !strings.Contains(n.lines[0], "x25519 is preferred to X25519MLKEM768") {
			t.Errorf("%s: %q", c.name, n.lines)
		}
	}
}

// A reason does not repeat the name of an item that is one primitive alone.
func TestReasonWithoutOwnName(t *testing.T) {
	verdict := judgement.Verdict{Classification: judgement.NonCompliant, Reasons: []judgement.Reason{{Primitives: []string{"TLS-1.2"}}}}
	if got := withoutOwnName(verdict, []string{"TLS-1.2"}); len(got.Reasons[0].Primitives) != 0 || got.Classification != judgement.NonCompliant {
		t.Errorf("one primitive: %+v", got)
	}
	if len(verdict.Reasons[0].Primitives) != 1 {
		t.Error("the verdict given was changed")
	}
	if got := withoutOwnName(verdict, []string{"TLS-1.2", "SHA-1"}); len(got.Reasons[0].Primitives) != 1 {
		t.Errorf("two primitives: %+v", got)
	}
}
