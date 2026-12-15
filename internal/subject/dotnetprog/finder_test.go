package dotnetprog_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/dotnetprog"
)

// TestPolicyHostMatches keeps the finder's copy of the policy's "host"
// name (it cannot import policy without a cycle) from drifting.
func TestPolicyHostMatches(t *testing.T) {
	if dotnetprog.PolicyHost != policy.ProtocolHost {
		t.Errorf("finder uses %q, policy uses %q", dotnetprog.PolicyHost, policy.ProtocolHost)
	}
}

// TestStacksAndTable checks a listed program is a readiness part that says
// no, naming its file, and a row of the table only with readiness answers.
func TestStacksAndTable(t *testing.T) {
	report := &hostreport.Report{DotNetPrograms: []hostreport.DotNetProgram{{Path: "/app/old.exe", Target: "4.5", Why: "built for 4.5"}}}
	parts := dotnetprog.Finder{}.Stacks(report)
	if len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyNo || parts[0].File != "/app/old.exe" || parts[0].What != ".NET Framework program old.exe" {
		t.Fatalf("parts %+v", parts)
	}
	if items := (dotnetprog.Finder{}).TableItems(report); len(items) != 0 {
		t.Errorf("table items without readiness: %v", items)
	}
	report.PQReadiness = &hostreport.PQReadiness{}
	if items := (dotnetprog.Finder{}).TableItems(report); len(items) != 1 {
		t.Errorf("table items %v", items)
	}
}
