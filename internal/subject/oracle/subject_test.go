package oracle_test

// The tests of Oracle Net as a subject. They are in an outside test package
// because they use the policy, which uses the list of subjects, which holds
// Oracle Net.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/oraclereport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestJudge checks that a detected Oracle listener is classified through its
// primitive, and that nothing is classified when none is found.
func TestJudge(t *testing.T) {
	p := policy.Default(list.All())

	found := &netreport.Server{Oracle: &oraclereport.Report{ListenerDetected: true, Encryption: "NNE or none", Primitives: oraclereport.AllPrimitives()}}
	verdicts := p.JudgeServer(found).Of("oracle")
	verdict := verdicts.Of(oraclereport.PartOracleNet, oraclereport.ItemOracleNet)
	if verdict.Classification != policy.NonCompliant || !strings.Contains(verdict.Reason(), "not quantum-safe") {
		t.Errorf("classification = %q (%q)", verdict.Classification, verdict.Reason())
	}
	if len(verdicts.NonCompliant) != 1 || !strings.HasPrefix(verdicts.NonCompliant[0], "Encryption: Oracle Net without TLS (Oracle-NNE: ") {
		t.Errorf("non-compliant = %v", verdicts.NonCompliant)
	}

	missing := &netreport.Server{Oracle: &oraclereport.Report{Primitives: []string{}}}
	none := p.JudgeServer(missing).Of("oracle")
	if none.Of(oraclereport.PartOracleNet, oraclereport.ItemOracleNet).Classification != "" || len(none.NonCompliant) != 0 {
		t.Errorf("nothing found, but classified %q with findings %v", none.Of(oraclereport.PartOracleNet, oraclereport.ItemOracleNet).Classification, none.NonCompliant)
	}
}
