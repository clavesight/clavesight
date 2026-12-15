package java_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/java"
)

// TestLibraryPolicyHostMatches keeps the finder's copy of the policy's
// "host" name (it cannot import policy without a cycle) from drifting.
func TestLibraryPolicyHostMatches(t *testing.T) {
	if java.PolicyHost != policy.ProtocolHost {
		t.Errorf("finder uses %q, policy uses %q", java.PolicyHost, policy.ProtocolHost)
	}
}

// found counts what a finder tells the search.
type found struct{ unreadable int }

func (f *found) Note(topic, path string) {}
func (f *found) Unreadable()             { f.unreadable++ }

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
	return &hostreport.Report{JavaLibraries: []hostreport.JavaLibrary{
		{Name: "Bouncy Castle", Artifact: "bcprov", Version: "1.87", Archive: "/opt/app.war", Inside: "WEB-INF/lib/bcprov.jar", Capabilities: []string{"ML-KEM"}},
		{Name: "Bouncy Castle", Artifact: "bcpkix", Version: "1.87", Archive: "/opt/app.war", Inside: "WEB-INF/lib/bcpkix.jar", Capabilities: []string{}},
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.87", Archive: "/opt/tls.jar", Capabilities: []string{hostreport.JavaBouncyCastleTLS, hostreport.JavaBCTLSHybridFirst}},
	}}
}

// TestOwnership checks the package manager is asked once for an archive,
// and the answer goes to every library inside it.
func TestOwnership(t *testing.T) {
	report := sample()
	paths := java.LibraryFinder{}.Paths(report)
	if len(paths) != 2 || paths[0] != "/opt/app.war" || paths[1] != "/opt/tls.jar" {
		t.Fatalf("paths %v", paths)
	}
	java.LibraryFinder{}.SetPackage(report, "/opt/app.war", &hostreport.Package{Name: "app"})
	if report.JavaLibraries[0].Package == nil || report.JavaLibraries[1].Package == nil || report.JavaLibraries[2].Package != nil {
		t.Errorf("packages %+v", report.JavaLibraries)
	}
}

// TestStacksAndOthers checks that only the TLS part is a readiness part,
// and the others are the rows of the table of other libraries.
func TestStacksAndOthers(t *testing.T) {
	report := sample()
	parts := java.LibraryFinder{}.Stacks(report)
	if len(parts) != 1 || parts[0].File != "/opt/tls.jar" || parts[0].PostQuantum != hostreport.ReadyYes {
		t.Fatalf("parts %+v", parts)
	}
	others := java.LibraryFinder{}.Others(report, map[string]bool{parts[0].Path: true})
	if len(others) != 2 || others[0].Name != "Bouncy Castle 1.87 (bcprov)" || others[0].Where != "/opt/app.war!WEB-INF/lib/bcprov.jar" {
		t.Errorf("others %+v", others)
	}
}

// The installations' table is sorted by the policy's classification names,
// which the finder keeps its own copies of (it may not import policy); this
// fails if they ever drift apart.
func TestClassificationNamesMatch(t *testing.T) {
	if java.ClassRecommended != policy.Recommended || java.ClassAcceptable != policy.Acceptable ||
		java.ClassNonCompliant != policy.NonCompliant || java.ClassUnclassified != policy.Unclassified {
		t.Error("the finder's classification names differ from the policy's")
	}
}
