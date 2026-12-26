package output

// These tests check the Markdown form of a scan report: that it has the
// same content as the text report, and that nothing taken from the machine
// scanned can change the layout or add a link, an image or raw HTML.

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// hostile is text a malicious server might send: it tries to start a
// heading, make a link, an image, a code span and a table cell, add raw
// HTML, and pass a terminal code.
const hostile = "evil\n# Heading\n[click](javascript:alert(1)) ![pic](http://e.example/x.png) <script>alert(1)</script> `code | cell \x1b[2J *bold* _it_ ~~gone~~ &amp;"

// unescaped are pieces of the hostile text that must not appear as they
// are: each is dangerous only without the backslash that escapes it.
var unescaped = []string{"\x1b", "](javascript", "![pic]", "<script>", "`code", "*bold*", "_it_", "~~gone~~", "&amp;", "| cell"}

// The patterns of checkMarkdownIsSafe, made once: it looks at every line of
// long reports.
var (
	ownLink      = regexp.MustCompile(`^\]\(#[\p{L}\p{N}_-]+\)`)
	linkMiddle   = regexp.MustCompile(`(^|[^\\])\]\(`)
	emptyRow     = regexp.MustCompile(`^\|( +\|)+$`)
	headingStart = regexp.MustCompile(`^#{1,4} `)
)

// isUnescaped says whether a piece is in a text with no backslash before it.
// (A pattern would do, but takes a second over the longest reports.)
func isUnescaped(text, piece string) bool {
	for at := 0; ; {
		next := strings.Index(text[at:], piece)
		if next < 0 {
			return false
		}
		at += next
		if at == 0 || text[at-1] != '\\' {
			return true
		}
		at++
	}
}

// checkMarkdownIsSafe fails the test if any hostile piece got through, or
// if any line is not one that clavesight itself writes.
func checkMarkdownIsSafe(t *testing.T, markdown string) {
	t.Helper()
	for _, bad := range unescaped {
		// An escaped character has a backslash in front, so only a match
		// with no backslash before it is a problem.
		if isUnescaped(markdown, bad) {
			t.Errorf("the Markdown contains %q unescaped:\n%s", bad, markdown)
		}
	}
	// The only links clavesight writes are the host report's contents,
	// to a heading of the same page: "](#" and letters, digits and
	// hyphens. Hostile text has its brackets escaped, so it makes none.
	for _, at := range linkMiddle.FindAllStringIndex(markdown, -1) {
		start := at[1] - 2 // the "](" itself
		if !ownLink.MatchString(markdown[start:]) {
			t.Errorf("a link that is not to a heading of the page: %q", markdown[start:min(start+40, len(markdown))])
		}
	}
	lines := strings.Split(markdown, "\n")
	for i := 1; i < len(lines); i++ {
		// Every table has column names, so the row above a table's
		// separator line (|---|) is never empty.
		if strings.HasPrefix(lines[i], "|---") && emptyRow.MatchString(lines[i-1]) {
			t.Errorf("a table without column names: %q", lines[i-1])
		}
	}
	for _, line := range lines {
		// A heading must be one of ours: a hash, a space, and no more than
		// four hashes. Hostile text has its hashes escaped.
		if strings.HasPrefix(line, "#") && !headingStart.MatchString(line) {
			t.Errorf("a heading that is not ours: %q", line)
		}
	}
}

func tlsExample() *netreport.Server {
	verdicts := judged(
		[4]string{tlsreport.PartVersion, "TLS 1.2", "compliant-not-preferred", ""},
		[4]string{tlsreport.PartTLS13Group, "X25519MLKEM768", "compliant", ""},
		[4]string{tlsreport.PartEndEntityKey, "ab12", "non-compliant", "P-256: moving away from P-256"})
	verdicts.NonCompliant = []string{"Certificate key: ECDSA P-256 (moving away from P-256)"}
	return &netreport.Server{
		Verdicts:          &judgement.Verdicts{Subjects: map[string]*judgement.Report{"tls": verdicts}, Policy: &policyinfo.Info{Name: "Test policy", Version: "1", Source: "built-in"}},
		Target:            netreport.Target{Host: "example.test", Port: 443, IPAddress: "192.0.2.1"},
		Service:           "TLS",
		ProtocolDetection: "detected automatically",
		ScanStarted:       time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC),
		TLS: &tlsreport.Report{
			ProtocolVersions: []tlsreport.VersionReport{
				{Version: "TLS 1.2", Supported: true},
				{Version: "TLS 1.0", Supported: false},
			},
			KeyExchange: tlsreport.KeyExchangeReport{
				TLS13Groups: []tlsreport.GroupReport{{ID: "0x11EC", Name: "X25519MLKEM768", Type: "hybrid post-quantum", Primitives: []string{"X25519", "ML-KEM-768"}}},
			},
			CipherSuites: []tlsreport.CipherSuiteListing{{
				Version: "TLS 1.2",
				Suites:  []tlsreport.CipherSuiteReport{{ID: "0xC02F", Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "ECDHE", Authentication: "RSA"}},
			}},
			Certificates: []tlsreport.CertificateReport{{
				Subject:           "CN=example.test",
				PublicKey:         certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"},
				SHA256Fingerprint: "ab12",
				VerificationError: "x509: certificate signed by unknown authority",
			}},
			Problems: []string{"something odd"},
		},
	}
}

// TestWriteMarkdownTLS: the same facts as the text report, as Markdown.
func TestWriteMarkdownTLS(t *testing.T) {
	var out strings.Builder
	if err := WriteMarkdown(list.All(), &out, tlsExample()); err != nil {
		t.Fatal(err)
	}
	markdown := out.String()
	for _, want := range []string{
		"# Clavesight report\n",
		"- **Target:** example.test port 443 (IP address 192.0.2.1)\n",
		"- **Policy:** Test policy, version 1 (built-in)\n",
		"## Non-compliant findings\n\nThis section lists everything that does not follow the policy, with the reason.\n\n- ❌ Certificate key: ECDSA P-256 (moving away from P-256)\n",
		"## Protocol versions\n",
		"| TLS 1.0 | no |  |\n",
		"| X25519MLKEM768 | Hybrid post-quantum | 0x11EC | ✅ compliant |\n",
		"| Name | Key exchange | Authentication | ID | Policy compliance |\n|---|---|---|---|---|\n",
		"| TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | ECDHE | RSA | 0xC02F |  |\n",
		"- **Subject:** CN=example.test\n",
		"- **Trusted:** no: it does not lead to a certificate authority this machine trusts\n",
		"### TLS 1.2 and older: ECDHE curves\n\n(none found)\n",
		"- something odd\n",
	} {
		if !strings.Contains(markdown, want) {
			t.Errorf("the Markdown is missing %q\n--- output ---\n%s", want, markdown)
		}
	}
	if strings.Contains(markdown, "\n\n\n") {
		t.Error("the Markdown has more than one blank line in a row")
	}
	checkMarkdownIsSafe(t, markdown)
}

// TestWriteMarkdownHostileTLS: hostile text in every place a TLS scan
// carries text from the server.
func TestWriteMarkdownHostileTLS(t *testing.T) {
	report := tlsExample()
	report.Target.Host = hostile
	report.Service = hostile
	report.TLS.ServerNameSent = hostile
	withTLSVerdicts(report.Verdicts, judgedWith([]string{hostile},
		[4]string{tlsreport.PartCipherSuite, tlsreport.CipherSuiteItem(report.TLS.CipherSuites[0].Version, hostile), "non-compliant", hostile}))
	report.TLS.Notes = []string{hostile}
	report.TLS.Problems = []string{hostile}
	report.TLS.CipherSuites[0].Suites[0].Name = hostile
	report.TLS.Certificates[0].Subject = hostile
	report.TLS.Certificates[0].Issuer = hostile
	report.TLS.Certificates[0].DNSNames = []string{hostile}
	report.TLS.Certificates[0].VerificationError = hostile
	report.TLS.Certificates[0].Chain = []tlsreport.ChainCertReport{{Subject: hostile, Issuer: hostile}}

	var out strings.Builder
	if err := WriteMarkdown(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	checkMarkdownIsSafe(t, out.String())
}

// TestWriteMarkdownHostileSSH: the same for an SSH scan, whose banner,
// algorithm names and host key fields all come from the server.
func TestWriteMarkdownHostileSSH(t *testing.T) {
	report := &netreport.Server{
		Target:  netreport.Target{Host: "ssh.test", Port: 22, IPAddress: "192.0.2.2"},
		Service: "SSH",
		SSH: &sshreport.Report{
			ServerBanner:      hostile,
			KeyExchange:       []sshreport.AlgorithmReport{{Name: hostile, Description: hostile}},
			HostKeyAlgorithms: []sshreport.AlgorithmReport{{Name: hostile}},
			ExtensionMarkers:  []sshreport.AlgorithmReport{{Name: hostile, Description: hostile}},
			HostKeys:          []sshreport.HostKeyReport{{KeyType: hostile, Algorithm: hostile, SHA256Fingerprint: hostile, UsedFor: []string{hostile}}},
			Notes:             []string{hostile},
			Problems:          []string{hostile},
		},
	}
	report.Verdicts = &judgement.Verdicts{Subjects: map[string]*judgement.Report{"ssh": judgedWith([]string{hostile},
		[4]string{sshreport.PartKeyExchange, hostile, "compliant", hostile})}}
	var out strings.Builder
	if err := WriteMarkdown(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	markdown := out.String()
	if !strings.Contains(markdown, "## Host keys\n") {
		t.Errorf("the SSH sections are missing:\n%s", markdown)
	}
	checkMarkdownIsSafe(t, markdown)
}

// fillText sets every text field in value to text, and gives every list two
// entries and every pointer something to point at, so that a report built
// from it has every section and every field in use. depth stops a type that
// contains itself (a redirect's report holds another report).
func fillText(value reflect.Value, text string, depth int) {
	if depth > 12 {
		return
	}
	switch value.Kind() {
	case reflect.String:
		value.SetString(text)
	case reflect.Bool:
		value.SetBool(true)
	case reflect.Ptr:
		value.Set(reflect.New(value.Type().Elem()))
		fillText(value.Elem(), text, depth+1)
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			if value.Type().Field(i).IsExported() {
				fillText(value.Field(i), text, depth+1)
			}
		}
	case reflect.Slice:
		value.Set(reflect.MakeSlice(value.Type(), 2, 2))
		for i := 0; i < 2; i++ {
			fillText(value.Index(i), text, depth+1)
		}
	}
}

// filledReports returns the Markdown writers for a scan report, a host
// report and a client report, each filled with text by fillText.
func filledReports(text string) map[string]func(*strings.Builder) error {
	hostReport := &hostreport.Report{}
	fillText(reflect.ValueOf(hostReport).Elem(), text, 0)
	scanReport := &netreport.Server{}
	fillText(reflect.ValueOf(scanReport).Elem(), text, 0)
	clientReport := &netreport.Client{}
	fillText(reflect.ValueOf(clientReport).Elem(), text, 0)
	return map[string]func(*strings.Builder) error{
		"host report":   func(out *strings.Builder) error { return WriteHostMarkdown(list.All(), out, hostReport) },
		"scan report":   func(out *strings.Builder) error { return WriteMarkdown(list.All(), out, scanReport) },
		"client report": func(out *strings.Builder) error { return WriteClientMarkdown(list.All(), out, clientReport) },
		"combined servers": func(out *strings.Builder) error {
			return WriteCombinedMarkdown(list.All(), out, []Part{{Server: scanReport}, {Name: text, Failure: text}})
		},
		"combined clients": func(out *strings.Builder) error {
			return WriteCombinedMarkdown(list.All(), out, []Part{{Client: clientReport}, {Client: clientReport}})
		},
	}
}

// TestMarkdownOfEverythingIsSafe fills every text field of each kind of
// report with hostile text and checks the Markdown.
func TestMarkdownOfEverythingIsSafe(t *testing.T) {
	for name, write := range filledReports(hostile) {
		var out strings.Builder
		if err := write(&out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Count(out.String(), "evil") < 20 {
			t.Errorf("%s: the hostile text reached only %d places: is the report filled in?", name, strings.Count(out.String(), "evil"))
		}
		t.Run(name, func(t *testing.T) { checkMarkdownIsSafe(t, out.String()) })
	}
}

// TestMarkdownLineStarts: scanned text that begins with a bullet, a number,
// a rule or four spaces must not become one in the Markdown.
func TestMarkdownLineStarts(t *testing.T) {
	// A starter matters only at the start of a line, after any markup that
	// clavesight itself puts there (a bullet, a table cell, a label).
	live := regexp.MustCompile(`^(- |\| |#{1,3} |- \*\*[^*]*\*\* |\*\*)?([-+]|\d+[.)]|-{3,}|={3,}) MARK`)
	for _, start := range []string{"- ", "+ ", "1. ", "2) ", "--- ", "=== ", "    "} {
		for name, write := range filledReports(start + "MARK") {
			var out strings.Builder
			if err := write(&out); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for _, line := range strings.Split(out.String(), "\n") {
				if (start != "    " && live.MatchString(line)) || strings.HasPrefix(line, "    ") {
					t.Errorf("%s, text starting %q: a line the text can control starts live: %q", name, start, line)
				}
			}
		}
	}
}

// TestWriteHostMarkdown: the host report has the same facts as the text.
func TestWriteHostMarkdown(t *testing.T) {
	report := &hostreport.Report{Mode: "host",
		Machine: hostreport.Machine{HostName: "web01", OSName: "Red Hat Enterprise Linux 9.9 (Plow)", OSID: "rhel",
			Addresses: []string{"10.0.0.5"}, Administrator: scalar.No},
		Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib64/libcrypto.so.3",
			Package: &softwarereport.Package{Manager: "rpm", Name: "openssl-libs", Version: "3.5.9-1.el9_9"},
		}},
		Verdicts: judgedWith([]string{"Library: OpenSSL 1.0.2"},
			[4]string{softwarereport.PartLibrary, "/usr/lib64/libcrypto.so.3", "compliant"},
			[4]string{cryptopolicyreport.PartPolicyTLSVersion, "TLS 1.2", "compliant-not-preferred", "TLS-1.2: TLS 1.3 is preferred"}),
		Notes:    []string{"a note"},
		FIPSMode: scalar.No, PackageManager: "rpm",
		CryptoPolicy: &cryptopolicyreport.Policy{Name: "DEFAULT:PQ", Files: []string{"/etc/crypto-policies/back-ends/opensslcnf.config"},
			TLSVersions:   []settingreport.Algorithm{{Name: "TLS 1.2"}},
			TLSGroupsNote: "not set by the policy"},
	}
	report.PQReadiness = readiness.Assess(list.All(), report)
	var out strings.Builder
	if err := WriteHostMarkdown(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	markdown := out.String()
	for _, want := range []string{
		"# Clavesight host report\n",
		"- **Machine:** web01\n",
		"- **System:** Red Hat Enterprise Linux 9.9 (Plow) (rhel)\n",
		"## TLS\n",
		"### Software\n",
		"| Name | For | Post-quantum | Reason | Policy compliance | In use by | Path |\n",
		"| OpenSSL 3.5.9 | TLS | ✅ ready | Supports ML-KEM, and it does not follow the crypto policy | ✅ compliant |  | /usr/lib64/libcrypto.so.3 |\n",
		"### Crypto policy\n",
		"#### TLS versions (OpenSSL)\n",
		"| TLS 1.2 | ⚠️ compliant (TLS-1.2: TLS 1.3 is preferred) |\n",
		"Not set by the policy.\n",
		"## Other non-compliant findings\n\nNon-compliant items not shown in the sections above.\n\n- Library: OpenSSL 1.0.2\n",
		"## Notes\n\nThis section lists other things the scan found, which may be worth knowing.\n\n- a note\n",
	} {
		if !strings.Contains(markdown, want) {
			t.Errorf("the Markdown is missing %q\n--- output ---\n%s", want, markdown)
		}
	}
	checkMarkdownIsSafe(t, markdown)
}

// TestSentenceCase: Markdown headings are in sentence case, with
// abbreviations and names keeping their own capitals.
func TestSentenceCase(t *testing.T) {
	for title, want := range map[string]string{
		"NON-COMPLIANT FINDINGS":         "Non-compliant findings",
		"TLS AND SSH SOFTWARE":           "TLS and SSH software",
		"IKEv1 TRANSFORMS":               "IKEv1 transforms",
		"VENDOR IDS":                     "Vendor IDs",
		".NET FRAMEWORK":                 ".NET Framework",
		"SECURE BOOT":                    "Secure Boot",
		"DISK AND BOOT":                  "Disk and boot",
		"ID":                             "ID",
		"NO PQ":                          "No PQ",
		"SCHUSESTRONGCRYPTO":             "SchUseStrongCrypto",
		"ORACLE NET LISTENER":            "Oracle Net listener",
		"PRF (key derivation)":           "PRF (key derivation)",
		"CONVERSATION BEFORE TLS (SMTP)": "Conversation before TLS (SMTP)",
		"SERVER'S CHOICE":                "Server's choice",
		"TLS 1.3 groups":                 "TLS 1.3 groups",
		"QUIC (HTTP/3)":                  "QUIC (HTTP/3)",
	} {
		if got := sentenceCase(title); got != want {
			t.Errorf("sentenceCase(%q) = %q, want %q", title, got, want)
		}
	}
}

// TestCombinedMarkdown checks the document made for several targets: one
// title, the overview table, then each report under a heading naming it.
func TestCombinedMarkdown(t *testing.T) {
	second := tlsExample()
	second.Target.Host = "second.example"
	var out strings.Builder
	err := WriteCombinedMarkdown(list.All(), &out, []Part{
		{Server: tlsExample()},
		{Name: "down.example port 443", Failure: "connection refused"},
		{Server: second},
	})
	if err != nil {
		t.Fatal(err)
	}
	markdown := out.String()
	checkMarkdownIsSafe(t, markdown)
	if strings.Count(markdown, "# Clavesight report\n") != 1 {
		t.Errorf("want one title:\n%s", markdown)
	}
	for _, want := range []string{
		"## Overview",
		"| Target | Service | Key exchange | Certificate or host key | PQ readiness |",
		"| down.example port 443 | scan failed: connection refused | ❓ **Unknown** | ❓ **Unknown** |",
		"\n# second.example port 443\n",
	} {
		if !strings.Contains(markdown, want) {
			t.Errorf("the document does not have %q:\n%s", want, markdown)
		}
	}
	if strings.Contains(markdown, "# down.example") {
		t.Error("the failed scan has a report heading")
	}
}

// TestHostMarkdownHasContents: the host report's Markdown starts with a
// list of links to its sections, just before the first one, and each link
// is the one Markdown viewers make for that heading.
func TestHostMarkdownHasContents(t *testing.T) {
	var out strings.Builder
	report := &hostreport.Report{Mode: "host", DiskSearch: &hostreport.DiskSearch{}, Problems: []string{"something odd"}}
	if err := WriteHostMarkdown(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	markdown := out.String()
	checkMarkdownIsSafe(t, markdown)
	contents := strings.Index(markdown, "**Contents**")
	first := strings.Index(markdown, "## What was searched\n")
	if contents < 0 || first < 0 || contents > first {
		t.Errorf("the contents should come just before the first section:\n%s", markdown)
	}
	for _, want := range []string{"- [What was searched](#what-was-searched)\n", "- [Problems](#problems)\n"} {
		if !strings.Contains(markdown, want) {
			t.Errorf("the contents do not have %q:\n%s", want, markdown)
		}
	}

	// A server report has none.
	out.Reset()
	if err := WriteMarkdown(list.All(), &out, tlsExample()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "**Contents**") || strings.Contains(out.String(), "](#") {
		t.Errorf("a server report should have no contents:\n%s", out.String())
	}
}

// TestMarkdownAnchor checks the link targets made for headings: small
// letters, spaces made hyphens, punctuation left out, and a repeated
// heading numbered as GitHub numbers it.
func TestMarkdownAnchor(t *testing.T) {
	text := &document{markdown: true}
	tests := []struct{ heading, want string }{
		{"TLS and SSH software", "tls-and-ssh-software"},
		{".NET Framework", "net-framework"},
		{"Protocol versions (server / client)", "protocol-versions-server--client"},
		{"Notes", "notes"},
		{"Notes", "notes-1"},
		{"Notes", "notes-2"},
	}
	for _, test := range tests {
		if got := mdAnchor(text, test.heading); got != test.want {
			t.Errorf("mdAnchor(%q) = %q, want %q", test.heading, got, test.want)
		}
	}
}
