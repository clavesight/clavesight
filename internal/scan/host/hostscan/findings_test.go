package hostscan

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestClassifyOpenSSH checks that the OpenSSH server and client are judged
// on the key exchanges they really use (their readiness answers), so an
// sshd_config that sets nothing still gets a verdict, and that one whose
// answer is not known is left unjudged.
func TestClassifyOpenSSH(t *testing.T) {
	report := &hostreport.Report{
		SSHServers: []opensshreport.Server{
			{Path: "/etc/ssh/sshd_config", Version: "10.0"},
			{Path: "/usr/local/etc/sshd_config", Version: "8.4"},
		},
		SSHClients: []opensshreport.Client{{Path: "/etc/ssh/ssh_config", Version: "8.4"}},
		PQReadiness: &hostreport.PQReadiness{Parts: []hostreport.PQPart{
			{Protocol: "SSH", Path: "/etc/ssh/sshd_config", PostQuantum: hostreport.ReadyYes},
			{Protocol: "SSH", Path: "/usr/local/etc/sshd_config", PostQuantum: hostreport.ReadyUnknown},
			{Protocol: "SSH", Path: "/etc/ssh/ssh_config", PostQuantum: hostreport.ReadyNo},
		}},
	}
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)

	if got := class(report, opensshreport.PartOpenSSHServer, report.SSHServers[0].Path); got != policy.Compliant {
		t.Errorf("OpenSSH server 10.0: got %q, want %q", got, policy.Compliant)
	}
	if got := class(report, opensshreport.PartOpenSSHServer, report.SSHServers[1].Path); got != "" {
		t.Errorf("OpenSSH server with no answer: got %q, want nothing", got)
	}
	client := report.SSHClients[0]
	verdict := report.Verdicts.Of(opensshreport.PartOpenSSHClient, client.Path)
	if verdict.Classification != policy.NonCompliant || verdict.Reason() == "" {
		t.Errorf("OpenSSH client 8.4: got %q (%q), want %q with a reason", verdict.Classification, verdict.Reason(), policy.NonCompliant)
	}
	want := opensshreport.ClientItem(client) + " (" + verdict.Reason() + ")"
	if !slices.Contains(report.Verdicts.NonCompliant, want) {
		t.Errorf("findings %q lack %q", report.Verdicts.NonCompliant, want)
	}
}

// TestClassifyBouncyCastle checks that Bouncy Castle's algorithms part is
// judged on having ML-KEM's classes, whatever its archive is called, and
// that its other parts, which hold no algorithms, are left unjudged.
func TestClassifyBouncyCastle(t *testing.T) {
	report := &hostreport.Report{JavaLibraries: []javareport.Library{
		{Name: "Bouncy Castle", Artifact: "org.bouncycastle:bcprov-jdk18on", Version: "1.80", Archive: "/a.jar", FoundInFile: []string{"ML-KEM", "ML-DSA"}},
		{Name: "Bouncy Castle", Artifact: "bcprov", Version: "1.64", Archive: "/soapui/lib/bcprov-jdk15on-1.64.jar", FoundInFile: []string{}},
		{Name: "Bouncy Castle", Artifact: "bcpkix", Version: "1.80", Archive: "/c.jar"},
	}}
	report.PQReadiness = readiness.Assess(list.All(), report)
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)

	want := []string{policy.Compliant, policy.NonCompliant, ""}
	for i, l := range report.JavaLibraries {
		got := class(report, javareport.PartJavaLibrary, javareport.LibraryItem(l))
		if got != want[i] {
			t.Errorf("%s %s (%s): got %q, want %q", l.Name, l.Version, l.Artifact, got, want[i])
		}
	}
	old := report.JavaLibraries[1]
	reason := report.Verdicts.Of(javareport.PartJavaLibrary, javareport.LibraryItem(old)).Reason()
	if item := javareport.LibraryItem(old) + " (" + reason + ")"; !slices.Contains(report.Verdicts.NonCompliant, item) {
		t.Errorf("findings %q lack %q", report.Verdicts.NonCompliant, item)
	}
}

// TestBouncyCastleTLSPart checks that Bouncy Castle's TLS part counts in
// the TLS answer and is judged by the policy on what its TLS offers by
// default (collectors/java/bctls.go), and that the other parts stay out of the answer.
func TestBouncyCastleTLSPart(t *testing.T) {
	report := &hostreport.Report{JavaLibraries: []javareport.Library{
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.87", Archive: "/opt/shop.war", Inside: "WEB-INF/lib/bctls.jar",
			FoundInFile: []string{"ML-KEM", catalogue.ArchiveTLS, "X25519MLKEM768", catalogue.ArchiveHybridFirst}},
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.84", Archive: "/b.jar", FoundInFile: []string{catalogue.ArchiveTLS, "X25519MLKEM768"}},
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.80", Archive: "/c.jar", FoundInFile: []string{catalogue.ArchiveTLS}},
		{Name: "Bouncy Castle", Artifact: "bctls-fips", Version: "2.1.25", Archive: "/d.jar", FoundInFile: []string{catalogue.ArchiveTLS}},
		{Name: "Bouncy Castle", Artifact: "bcprov", Version: "1.87", Archive: "/e.jar", FoundInFile: []string{"ML-KEM"}},
	}}
	report.PQReadiness = readiness.Assess(list.All(), report)
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)

	got := []string{}
	for _, part := range report.PQReadiness.Parts {
		got = append(got, part.What+" "+part.Path+" "+part.PostQuantum)
	}
	want := []string{
		"Bouncy Castle TLS 1.87 (bctls) /opt/shop.war!WEB-INF/lib/bctls.jar yes",
		"Bouncy Castle TLS 1.84 (bctls) /b.jar yes",
		"Bouncy Castle TLS 1.80 (bctls) /c.jar no",
		"Bouncy Castle TLS 2.1.25 (bctls-fips) /d.jar no",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("parts:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if report.PQReadiness.Answer(hostreport.AnswerTLS) != hostreport.ReadyPartly {
		t.Errorf("TLS answer %q, want partly", report.PQReadiness.Answer(hostreport.AnswerTLS))
	}
	verdicts := []string{policy.Compliant, policy.NotPreferred, policy.NonCompliant, policy.NonCompliant, policy.Compliant}
	for i, l := range report.JavaLibraries {
		got := class(report, javareport.PartJavaLibrary, javareport.LibraryItem(l))
		if got != verdicts[i] {
			t.Errorf("%s (%s): got %q, want %q", l.Version, l.Artifact, got, verdicts[i])
		}
	}
}

// class is the policy's classification of one item of a judged report, ""
// if it was not judged.
func class(report *hostreport.Report, part, item string) string {
	return report.Verdicts.Of(part, item).Classification
}
