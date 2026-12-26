package layout

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// lines is a Drawing that writes one line for each thing drawn. Whatever the
// TLS layout does not use is left to the embedded nil interface, as in
// fakeDrawing.
type lines struct {
	subject.Drawing
	text *strings.Builder
}

func newLines() lines { return lines{text: &strings.Builder{}} }

func (l lines) put(what, text string) { fmt.Fprintf(l.text, "%s|%s\n", what, text) }

func (l lines) Section(title, _ string)      { l.put("section", title) }
func (l lines) Subheading(title string)      { l.put("part", title) }
func (l lines) Label(_ int, text string)     { l.put("label", text) }
func (l lines) Note(text string)             { l.put("note", text) }
func (l lines) Gap()                         {}
func (l lines) Table(_ int, rows [][]string) { l.rows(rows) }
func (l lines) VerdictColumn() string        { return "VERDICT" }
func (l lines) YesNo(yes bool) string        { return fmt.Sprint(yes) }
func (l lines) NoneIfEmpty(text string) string {
	if text == "" {
		return "(none)"
	}
	return text
}
func (l lines) NamedTable(_ int, _ []string, rows [][]string) { l.rows(rows) }
func (l lines) VerdictCell(v judgement.Verdict) string        { return "<" + v.Classification + ">" }
func (l lines) VerdictSuffix(v judgement.Verdict) string {
	if v.Classification == "" {
		return ""
	}
	return " <" + v.Classification + ">"
}

func (l lines) rows(rows [][]string) {
	for _, row := range rows {
		l.put("row", strings.Join(row, "|"))
	}
}

func TestTLSIdentity(t *testing.T) {
	for _, test := range []struct {
		report *tlsreport.Report
		more   [][]string
		want   string
	}{
		{nil, nil, ""},
		{&tlsreport.Report{}, nil, ""},
		{&tlsreport.Report{ServerNameSent: "a.example"}, nil, "row|Server name sent:|a.example\n"},
		{nil, [][]string{{"Banner:", "hello"}}, "row|Banner:|hello\n"},
	} {
		d := newLines()
		TLSIdentity(d, test.report, test.more)
		if got := d.text.String(); got != test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}

// TestDTLSNames: a DTLS report has its own names, and no DTLS 1.3 parts if the
// server has nothing for them.
func TestDTLSNames(t *testing.T) {
	draw := func(version string, change func(*tlsreport.Report)) string {
		report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: version, Supported: true}}}
		if change != nil {
			change(report)
		}
		d := newLines()
		TLSDetails(d, report, nil)
		return d.text.String()
	}
	check := func(name, got string, with, without []string) {
		t.Helper()
		for _, text := range with {
			if !strings.Contains(got, text) {
				t.Errorf("%s: no %q in\n%s", name, text, got)
			}
		}
		for _, text := range without {
			if strings.Contains(got, text) {
				t.Errorf("%s: %q in\n%s", name, text, got)
			}
		}
	}
	check("TLS", draw("TLS 1.2", nil), []string{"part|TLS 1.3 groups", "part|TLS 1.3\n", "part|TLS 1.2 and older: ECDHE curves", "row|TLS 1.2|true|<>"}, []string{"DTLS"})
	check("DTLS 1.2", draw("DTLS 1.2", nil), []string{"part|DTLS 1.2 and older: ECDHE curves", "part|DTLS 1.2\n"}, []string{"1.3", "part|TLS"})
	full := draw("DTLS 1.3", func(r *tlsreport.Report) {
		r.KeyExchange.TLS13Groups = []tlsreport.GroupReport{{Name: "x25519"}}
		r.KeyExchange.TLS13GroupsPreference = tlsreport.PreferenceClient
		r.KeyExchange.LegacyECDHECurvesPreference = tlsreport.PreferenceServer
		r.KeyExchange.LegacyDHEGroups = []tlsreport.DHEGroupReport{{Bits: 2048}}
		r.SignatureSchemes.TLS13 = []tlsreport.SchemeReport{{Name: "ed25519"}}
	})
	check("DTLS 1.3", full, []string{"part|DTLS 1.3 groups\nnote|The server follows the client's order", "part|DTLS 1.3\nrow|ed25519",
		"ECDHE curves\nnote|The server enforces its own order", "row|2048 bits|Finite-field Diffie-Hellman|<>"}, nil)
}

func TestCertificateDetails(t *testing.T) {
	date := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	key := certinfo.PublicKeyReport{Algorithm: "ECDSA", Curve: "P-256", Bits: 256}
	v := &judgement.Report{}
	v.Add(tlsreport.PartRootKey, "root", judgement.Verdict{Classification: "bad"})
	d := newLines()
	writeCertificate(d, 1, tlsreport.CertificateReport{Subject: "CN=a", Issuer: "CN=i", NotBefore: date, NotAfter: date, PublicKey: key,
		VerificationError: "x509: certificate signed by unknown authority", IssuerMatch: "signature checked",
		Chain: []tlsreport.ChainCertReport{
			{Subject: "CN=known", Issuer: "CN=root", IssuerFingerprint: "aa", PublicKey: key, NotAfter: date, IssuerMatch: tlsreport.IssuerMatchName},
			{Subject: "CN=lost", Issuer: "CN=nowhere", PublicKey: key, NotAfter: date},
			{Subject: "CN=root", Issuer: "CN=root", PublicKey: key, NotAfter: date, FromTrustStore: true, SHA256Fingerprint: "root"},
		}}, v)
	got := d.text.String()
	for _, want := range []string{
		"row|Trusted:|no: it does not lead to a certificate authority this machine trusts\n",
		"row|Issuer found:|yes, signature checked\n",
		"label|Rest of the chain (certificate authorities):\n",
		"row|CN=known [issuer matched by " + tlsreport.IssuerMatchName + "]|",
		"row|CN=lost [issuer not known: not sent, and not in this machine's trust store]|",
		"row|CN=root [root from this machine's trust store, not sent by the server]|",
		" <bad>|", "|2026-12-23\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	d = newLines()
	writeCertificate(d, 1, tlsreport.CertificateReport{Subject: "CN=a", Issuer: "CN=a", TrustedBySystem: true}, nil)
	got = d.text.String()
	if !strings.Contains(got, "row|Trusted:|yes\n") || !strings.Contains(got, "row|Issuer found:|(self-signed)\n") ||
		!strings.Contains(got, "(self-signed: the signature is not relied on, so not classified)") || strings.Contains(got, "label|") {
		t.Errorf("self-signed and alone:\n%s", got)
	}
}

func TestWhyNotTrusted(t *testing.T) {
	for goError, want := range map[string]string{
		"x509: certificate signed by unknown authority (possibly because of x)":            "it does not lead to a certificate authority this machine trusts",
		"x509: certificate has expired or is not yet valid: current time 2026 is after it": "it has expired or is not yet valid",
		"x509: certificate is valid for a.example, not b.example":                          "it is issued for a.example, not b.example",
		"x509: something new": "something new",
		"":                    "",
	} {
		if got := untrustedReason(goError); got != want {
			t.Errorf("%q: %q, want %q", goError, got, want)
		}
	}
	for _, test := range []struct {
		match string
		self  bool
		want  string
	}{{"", true, "(self-signed)"}, {"", false, "no: not sent, and not in this machine's trust store"}, {"x", false, "yes, x"}} {
		if got := issuerFound(test.match, test.self); got != test.want {
			t.Errorf("%q %v: %q", test.match, test.self, got)
		}
	}
}
