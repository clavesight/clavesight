package java_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/java"
)

// sample is two libraries in one archive and Bouncy Castle's TLS part in
// another.
func sample() *hostreport.Report {
	report := &hostreport.Report{JavaLibraries: []javareport.Library{
		{Name: "Bouncy Castle", Artifact: "bcprov", Version: "1.87", Archive: "/opt/app.war", Inside: "WEB-INF/lib/bcprov.jar", FoundInFile: []string{"ML-KEM"}},
		{Name: "Bouncy Castle", Artifact: "bcpkix", Version: "1.87", Archive: "/opt/app.war", Inside: "WEB-INF/lib/bcpkix.jar", FoundInFile: []string{}},
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.87", Archive: "/opt/tls.jar", FoundInFile: []string{"TLS", "X25519MLKEM768", "X25519MLKEM768 first"}},
	}}
	java.LibraryFinder{}.AnswerEntries(report)
	return report
}

// plain is a Drawing that writes no verdicts.
type plain struct{ subject.Drawing }

func (plain) PolicyColumn(judgement.Verdict, []string) string { return "" }

// TestStacksAndOthers checks that only the TLS part is a readiness part, and
// that every library is offered to the table of other libraries (the report
// leaves out those that have a row of their own).
func TestStacksAndOthers(t *testing.T) {
	report := sample()
	parts := java.LibraryFinder{}.Stacks(report)
	if len(parts) != 1 || parts[0].File != "/opt/tls.jar" || parts[0].PostQuantum != hostreport.ReadyYes {
		t.Fatalf("parts %+v", parts)
	}
	others := java.LibraryFinder{}.Rows(report, &judgement.Report{}, plain{}).Others
	if len(others) != 3 || others[0].Name != "Bouncy Castle 1.87 (bcprov)" || others[0].Where != "/opt/app.war!WEB-INF/lib/bcprov.jar" {
		t.Errorf("others %+v", others)
	}
}

// An SSH library is a part, which goes by the Bouncy Castle that it runs with.
func TestSSHLibraries(t *testing.T) {
	bouncyCastle := func(version, archive, inside string) javareport.Library {
		return javareport.Library{Name: "Bouncy Castle", Artifact: "org.bouncycastle:bcprov-jdk18on", Version: version, Archive: archive, Inside: inside}
	}
	mina := func(archive, inside string) javareport.Library {
		return javareport.Library{Name: "Apache MINA SSHD", Artifact: "org.apache.sshd:sshd-core", Version: "2.21.0", Archive: archive, Inside: inside}
	}
	report := &hostreport.Report{JavaLibraries: []javareport.Library{
		mina("/opt/a/sshd-core.jar", ""), bouncyCastle("1.9", "/opt/a/old.jar", ""), bouncyCastle("1.84", "/opt/a/bcprov.jar", ""),
		mina("/opt/b/app.war", "WEB-INF/lib/sshd-core.jar"), bouncyCastle("1.70", "/opt/b/app.war", "WEB-INF/lib/bcprov.jar"), bouncyCastle("1.84", "/opt/b/bcprov.jar", ""),
		mina(`C:\c\sshd-core.jar`, ""), bouncyCastle("1.84", `C:\d\bcprov.jar`, ""),
	}}
	want := []string{hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyUnknown}
	parts := java.LibraryFinder{}.Stacks(report)
	if len(parts) != len(want) {
		t.Fatalf("%+v", parts)
	}
	for i, part := range parts {
		if part.PostQuantum != want[i] || part.Protocol != hostreport.AnswerSSH || part.What != "Apache MINA SSHD 2.21.0" {
			t.Errorf("%d: %+v", i, part.PQPart)
		}
	}
}
