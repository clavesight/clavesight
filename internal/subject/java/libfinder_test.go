package java_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/java"
)

// found counts what a finder tells the search.
type found struct{ unreadable int }

func (f *found) Note(subject.Topic, string) {}
func (f *found) Unreadable()                { f.unreadable++ }

// TestRecogniseCountsDamagedArchives checks an archive that is no archive is
// counted and taken, so the search stops with it.
func TestRecogniseCountsDamagedArchives(t *testing.T) {
	file := filepath.Join(t.TempDir(), "broken.jar")
	if err := os.WriteFile(file, []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &found{}
	if !(java.LibraryFinder{}).Recognise(&hostreport.Report{}, "/x/broken.jar", file, f) || f.unreadable != 1 {
		t.Errorf("damaged archive: unreadable %d", f.unreadable)
	}
}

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

// TestOwnership checks the package manager is asked once for an archive,
// and the answer goes to every library inside it.
func TestOwnership(t *testing.T) {
	report := sample()
	paths := java.LibraryFinder{}.Paths(report)
	if len(paths) != 2 || paths[0] != "/opt/app.war" || paths[1] != "/opt/tls.jar" {
		t.Fatalf("paths %v", paths)
	}
	java.LibraryFinder{}.SetPackage(report, "/opt/app.war", &softwarereport.Package{Name: "app"})
	if report.JavaLibraries[0].Package == nil || report.JavaLibraries[1].Package == nil || report.JavaLibraries[2].Package != nil {
		t.Errorf("packages %+v", report.JavaLibraries)
	}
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
