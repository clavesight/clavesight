package output

// These tests check the Markdown form of a scan report: that it has the
// same content as the text report, and that nothing taken from the machine
// scanned can change the layout or add a link, an image or raw HTML.

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/protocols/sshscan"
	"github.com/clavesight/protocols/tlsscan"
	"github.com/clavesight/scanner"
)

// hostile is text a malicious server might send: it tries to start a
// heading, make a link, an image, a code span and a table cell, add raw
// HTML, and pass a terminal code.
const hostile = "evil\n# Heading\n[click](javascript:alert(1)) ![pic](http://e.example/x.png) <script>alert(1)</script> `code` | cell \x1b[2J *bold* _it_ ~~gone~~ &amp;"

// unescaped are pieces of the hostile text that must not appear as they
// are: each is dangerous only without the backslash that escapes it.
var unescaped = []string{"\x1b", "](javascript", "![pic]", "<script>", "`code`", "*bold*", "_it_", "~~gone~~", "&amp;", "| cell"}

// checkMarkdownIsSafe fails the test if any hostile piece got through, or
// if any line is not one that clavesight itself writes.
func checkMarkdownIsSafe(t *testing.T, markdown string) {
	t.Helper()
	for _, bad := range unescaped {
		// An escaped character has a backslash in front, so only a match
		// with no backslash before it is a problem.
		if regexp.MustCompile(`(^|[^\\])` + regexp.QuoteMeta(bad)).MatchString(markdown) {
			t.Errorf("the Markdown contains %q unescaped:\n%s", bad, markdown)
		}
	}
	for _, line := range strings.Split(markdown, "\n") {
		ours := line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "- ") ||
			strings.HasPrefix(line, "|") || strings.HasPrefix(line, "**") || strings.HasPrefix(line, "(")
		if !ours {
			t.Errorf("a line that clavesight did not write: %q", line)
		}
		// A heading must be one of ours: a hash, a space, and no more than
		// three hashes. Hostile text has its hashes escaped.
		if strings.HasPrefix(line, "#") && !regexp.MustCompile(`^#{1,3} `).MatchString(line) {
			t.Errorf("a heading that is not ours: %q", line)
		}
	}
}

func tlsExample() *scanner.Report {
	return &scanner.Report{
		Target:            scanner.Target{Host: "example.test", Port: "443", IPAddress: "192.0.2.1"},
		Service:           "TLS",
		ProtocolDetection: "detected automatically",
		ScanStarted:       time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC),
		Policy:            &scanner.PolicyInfo{Name: "Test policy", Version: "1", Source: "built-in"},
		TLS: &tlsscan.Report{
			NonCompliant: []string{"Certificate key: ECDSA P-256 (moving away from P-256)"},
			ProtocolVersions: []tlsscan.VersionReport{
				{Version: "TLS 1.2", Supported: true, Classification: "acceptable"},
				{Version: "TLS 1.0", Supported: false},
			},
			KeyExchange: tlsscan.KeyExchangeReport{
				TLS13Groups: []tlsscan.GroupReport{{ID: "0x11EC", Name: "X25519MLKEM768", Type: "hybrid post-quantum", Classification: "recommended"}},
			},
			CipherSuites: []tlsscan.CipherSuiteListing{{
				Version: "TLS 1.2",
				Suites:  []tlsscan.CipherSuiteReport{{ID: "0xC02F", Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "ECDHE", Authentication: "RSA"}},
			}},
			Certificates: []tlsscan.CertificateReport{{
				Subject:           "CN=example.test",
				PublicKey:         tlsscan.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256", Classification: "non-compliant", Reason: "P-256: moving away from P-256"},
				VerificationError: "x509: certificate signed by unknown authority",
			}},
			Problems: []string{"something odd"},
		},
	}
}

// TestWriteMarkdownTLS: the same facts as the text report, as Markdown.
func TestWriteMarkdownTLS(t *testing.T) {
	var out strings.Builder
	if err := WriteMarkdown(&out, tlsExample()); err != nil {
		t.Fatal(err)
	}
	markdown := out.String()
	for _, want := range []string{
		"# Clavesight report\n",
		"- **Target:** example.test port 443 (IP address 192.0.2.1)\n",
		"- **Policy:** Test policy, version 1 (built-in)\n",
		"## NON-COMPLIANT FINDINGS\n\n- Certificate key: ECDSA P-256 (moving away from P-256)\n",
		"## PROTOCOL VERSIONS\n",
		"| TLS 1.0 | no |  |\n",
		"| X25519MLKEM768 | hybrid post-quantum | 0x11EC | recommended |\n",
		"| NAME | KEY EXCHANGE | AUTHENTICATION | ID | CLASSIFICATION |\n|---|---|---|---|---|\n",
		"| TLS\\_ECDHE\\_RSA\\_WITH\\_AES\\_128\\_GCM\\_SHA256 | ECDHE | RSA | 0xC02F |  |\n",
		"- **Subject:** CN=example.test\n",
		"- **Trusted:** no: x509: certificate signed by unknown authority\n",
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
	report.TLS.NonCompliant = []string{hostile}
	report.TLS.Notes = []string{hostile}
	report.TLS.Problems = []string{hostile}
	report.TLS.CipherSuites[0].Suites[0].Name = hostile
	report.TLS.CipherSuites[0].Suites[0].Reason = hostile
	report.TLS.Certificates[0].Subject = hostile
	report.TLS.Certificates[0].Issuer = hostile
	report.TLS.Certificates[0].DNSNames = []string{hostile}
	report.TLS.Certificates[0].VerificationError = hostile
	report.TLS.Certificates[0].Chain = []tlsscan.ChainCertReport{{Subject: hostile, Issuer: hostile}}

	var out strings.Builder
	if err := WriteMarkdown(&out, report); err != nil {
		t.Fatal(err)
	}
	checkMarkdownIsSafe(t, out.String())
}

// TestWriteMarkdownHostileSSH: the same for an SSH scan, whose banner,
// algorithm names and host key fields all come from the server.
func TestWriteMarkdownHostileSSH(t *testing.T) {
	report := &scanner.Report{
		Target:  scanner.Target{Host: "ssh.test", Port: "22", IPAddress: "192.0.2.2"},
		Service: "SSH",
		SSH: &sshscan.Report{
			ServerBanner:      hostile,
			NonCompliant:      []string{hostile},
			KeyExchange:       []sshscan.AlgorithmReport{{Name: hostile, Description: hostile, Classification: "recommended", Reason: hostile}},
			HostKeyAlgorithms: []sshscan.AlgorithmReport{{Name: hostile}},
			ExtensionMarkers:  []sshscan.AlgorithmReport{{Name: hostile, Description: hostile}},
			HostKeys:          []sshscan.HostKeyReport{{KeyType: hostile, Algorithm: hostile, SHA256Fingerprint: hostile, UsedFor: []string{hostile}}},
			Notes:             []string{hostile},
			Problems:          []string{hostile},
		},
	}
	var out strings.Builder
	if err := WriteMarkdown(&out, report); err != nil {
		t.Fatal(err)
	}
	markdown := out.String()
	if !strings.Contains(markdown, "## HOST KEYS\n") {
		t.Errorf("the SSH sections are missing:\n%s", markdown)
	}
	checkMarkdownIsSafe(t, markdown)
}
