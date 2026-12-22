package hostscan

import (
	"encoding/json"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// A saved result holds no readiness answer. Worked out again from the
// record alone, it must be the one the scan gave.
func TestSavedReportGivesTheSameReadiness(t *testing.T) {
	groups := []settingreport.Algorithm{{Name: "x25519", Primitives: []string{"X25519"}}}
	report := &hostreport.Report{
		FIPSMode: scalar.No,
		Libraries: []softwarereport.Library{
			{Name: "OpenSSL", UpstreamVersion: "3.5.9", Path: "/usr/lib64/libcrypto.so.3.5.9", FoundBy: "library folder"},
			{Name: "GnuTLS", UpstreamVersion: "3.8.10", Path: "/usr/lib64/libgnutls.so.30", FoundBy: "library folder",
				LibraryEvidence: softwarereport.LibraryEvidence{LookedFor: []string{"ML-KEM"}, FoundInFile: []string{"ML-KEM"}}},
		},
		CryptoPolicy: &cryptopolicyreport.Policy{Name: "DEFAULT", GnuTLSSet: true, GnuTLSGroups: groups},
		Java:         []javareport.Installation{{Path: "/usr/lib/jvm/java-25-openjdk", Version: "25.0.5.1"}},
	}
	report.Machine.Administrator = scalar.Yes
	report.ContainerFolders = []hostreport.ContainerFolder{{Folder: "/usr/lib/jvm", Is: "an image"}}
	recordUse(report, watchedFiles(report), running.Result{
		Processes: []running.Process{{Program: "/usr/sbin/nginx", Files: []string{"/usr/lib64/libcrypto.so.3.5.9"}, Ports: []int{443},
			Replaced: []string{"/usr/lib64/libssl.so.3", "/usr/lib64/libgnutls.so.30"}}},
	})
	report.ReadinessFacts.Images = []hostreport.ContainerImage{{Name: "image", Layers: []string{"/usr/lib/jvm"}}}
	report.PQReadiness = readiness.Assess(list.All(), report)

	line, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	saved := &hostreport.Report{}
	if err := json.Unmarshal(line, saved); err != nil {
		t.Fatal(err)
	}
	if saved.PQReadiness != nil {
		t.Fatal("the record holds the answer")
	}
	readiness.AssessSaved(list.All(), saved)
	want, _ := json.Marshal(report.PQReadiness)
	got, _ := json.Marshal(saved.PQReadiness)
	if string(got) != string(want) {
		t.Errorf("readiness read back:\n%s\nat the scan:\n%s", got, want)
	}
	if parts := report.PQReadiness.Parts; parts[0].Use != hostreport.UseListening || len(report.PQReadiness.Images) != 1 {
		t.Errorf("the test should cover use and images: %+v", report.PQReadiness)
	}
}

// A result saved by an earlier version has the answer and no facts.
func TestEarlierReportKeepsItsReadiness(t *testing.T) {
	report := &hostreport.Report{PQReadiness: &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyYes)}}
	readiness.AssessSaved(list.All(), report)
	if report.PQReadiness.Answer(hostreport.AnswerTLS) != hostreport.ReadyYes {
		t.Errorf("%+v", report.PQReadiness)
	}
}
