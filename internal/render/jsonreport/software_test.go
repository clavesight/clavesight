package jsonreport

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// The "software" list names each entry as the verdicts do, so that a reader of
// the JSON can put what a library can do beside what the policy says of it.
func TestSoftwareMatchesVerdicts(t *testing.T) {
	report := &hostreport.Report{
		Libraries: []softwarereport.Library{{Name: "OpenSSL", UpstreamVersion: "1.1.1", Path: "/usr/lib/libcrypto.so.1.1", FoundBy: "library folder"}},
		Java:      []javareport.Installation{{Path: "/usr/lib/jvm/java-11", Version: "11.0.20"}},
		JavaLibraries: []javareport.Library{{Name: "Bouncy Castle", Artifact: "bcprov", Version: "1.64", Archive: "/opt/shop.war",
			Inside: "WEB-INF/lib/bcprov.jar"}},
		GoPrograms: []goreport.Program{{Path: "/usr/bin/tool", GoVersion: "go1.21.1", UsesTLS: true}},
	}
	report.PQReadiness = readiness.Assess(list.All(), report)
	report.Verdicts = policy.Default(list.All()).JudgeHost(report)
	document := New(list.All(), results.Record{Kind: "host", Host: report})

	named := func(part, item string) bool {
		return slices.ContainsFunc(document.Judged.Software, func(a hostreport.Ability) bool { return a.Part == part && a.Item == item })
	}
	judged := 0
	for _, part := range []string{softwarereport.PartLibrary, javareport.PartJava, javareport.PartJavaLibrary, goreport.PartGoProgram} {
		for _, subject := range report.Verdicts.Subjects {
			for _, verdict := range subject.Items {
				if verdict.Part != part {
					continue
				}
				judged++
				if !named(part, verdict.Item) {
					t.Errorf("no software entry for the verdict on %s %q", part, verdict.Item)
				}
			}
		}
	}
	if judged != 4 || len(document.Judged.Software) != 4 {
		t.Errorf("%d verdicts, software %+v", judged, document.Judged.Software)
	}
	for _, a := range document.Judged.Software {
		if len(a.Primitives) == 0 {
			t.Errorf("%s %s has no primitives", a.Part, a.Item)
		}
	}
}
