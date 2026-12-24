package certfiles_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// rootFile makes a self-signed CA certificate with an RSA key, as found in
// a file.
func rootFile(name string) certreport.CertificateFile {
	return certreport.CertificateFile{Path: "/etc/" + name + ".pem", Format: "PEM", Subject: "CN=" + name,
		SHA256Fingerprint: "fp-" + name, SelfSigned: true, CA: true,
		PublicKey: &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}}
}

// TestRootFilesAreCounted: root CA certificates that fail only for their
// quantum-vulnerable key are one finding, not one each; the tables, which
// read the verdicts, still judge every one; and one alone is named.
func TestRootFilesAreCounted(t *testing.T) {
	judge := func(files ...certreport.CertificateFile) *hostreport.Report {
		report := &hostreport.Report{CertificateFiles: files}
		report.Verdicts = policy.BuiltIn(policy.Strict, list.All()).JudgeHost(report)
		return report
	}
	many := judge(rootFile("a"), rootFile("b"), rootFile("c"))
	findings := strings.Join(many.Verdicts.NonCompliant, "\n")
	if !strings.Contains(findings, "3 root CA certificates in files (quantum-vulnerable, and only the CA can replace the key)") ||
		strings.Contains(findings, "Certificate file") {
		t.Errorf("findings:\n%s", findings)
	}
	for _, name := range []string{"a", "b", "c"} {
		if got := class(many, certreport.PartCertificateFileKey, "fp-"+name); got != policy.NonCompliant {
			t.Errorf("%s judged %q", name, got)
		}
	}

	one := strings.Join(judge(rootFile("a")).Verdicts.NonCompliant, "\n")
	if !strings.Contains(one, "Certificate file /etc/a.pem (a)") || strings.Contains(one, "root CA certificates in files") {
		t.Errorf("one root:\n%s", one)
	}

	// A server's own self-signed certificate is not a root, so it is named.
	leaf := rootFile("leaf")
	leaf.CA = false
	mixed := strings.Join(judge(rootFile("a"), rootFile("b"), leaf).Verdicts.NonCompliant, "\n")
	if !strings.Contains(mixed, "2 root CA certificates in files") || !strings.Contains(mixed, "Certificate file /etc/leaf.pem (leaf)") {
		t.Errorf("mixed:\n%s", mixed)
	}

	// The same certificate in two files is counted once.
	again := rootFile("a")
	again.Path = "/usr/share/a.pem"
	twice := strings.Join(judge(rootFile("a"), again, rootFile("b")).Verdicts.NonCompliant, "\n")
	if !strings.Contains(twice, fmt.Sprintf("%d root CA certificates in files", 2)) {
		t.Errorf("duplicates:\n%s", twice)
	}
}

// class is the classification a report's verdicts give an item.
func class(report *hostreport.Report, part, item string) string {
	return report.Verdicts.Of(part, item).Classification
}
