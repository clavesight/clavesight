package dotnetprog_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/dotnetprog"
)

// rows are the rows the finder adds, where nothing was judged.
func rows(report *hostreport.Report) subject.TableRows {
	return dotnetprog.Finder{}.Rows(report, &judgement.Report{}, plain{})
}

// plain is a Drawing that writes no verdicts.
type plain struct{ subject.Drawing }

func (plain) PolicyColumn(judgement.Verdict, []string) string { return "" }

// TestStacksAndTable checks a listed program is a readiness part that says
// no, naming its file, and a row of the table only with readiness answers.
func TestStacksAndTable(t *testing.T) {
	report := &hostreport.Report{DotNetPrograms: []dotnetreport.Program{{Path: "/app/old.exe", Target: "4.5", Why: "built for 4.5"}}}
	parts := dotnetprog.Finder{}.Stacks(report)
	if len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyNo || parts[0].File != "/app/old.exe" || parts[0].What != ".NET Framework program old.exe" {
		t.Fatalf("parts %+v", parts)
	}
	if items := rows(report).Findings; len(items) != 0 {
		t.Errorf("table items without readiness: %v", items)
	}
	report.PQReadiness = &hostreport.PQReadiness{}
	if items := rows(report).Findings; len(items) != 1 {
		t.Errorf("table items %v", items)
	}
}
