package pptp_test

// The tests of PPTP as a subject. They are in an outside test package
// because they use the policy, which uses the list of subjects, which
// holds PPTP.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/pptpreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestJudge checks that a detected PPTP server is classified through its
// primitive, and that nothing is classified when none is found.
func TestJudge(t *testing.T) {
	p := policy.Default(list.All())

	found := &netreport.Server{PPTP: &pptpreport.Report{ServerDetected: true, Primitives: pptpreport.AllPrimitives()}}
	verdicts := p.JudgeServer(found).Of("pptp")
	verdict := verdicts.Of(pptpreport.PartPPTP, pptpreport.ItemPPTP)
	if verdict.Classification != policy.NonCompliant || !strings.Contains(verdict.Reason(), "RC4") {
		t.Errorf("classification = %q (%q)", verdict.Classification, verdict.Reason())
	}
	if len(verdicts.NonCompliant) != 1 || !strings.HasPrefix(verdicts.NonCompliant[0], "VPN protocol: PPTP (PPTP: ") {
		t.Errorf("non-compliant = %v", verdicts.NonCompliant)
	}

	missing := &netreport.Server{PPTP: &pptpreport.Report{Primitives: []string{}}}
	none := p.JudgeServer(missing).Of("pptp")
	if none.Of(pptpreport.PartPPTP, pptpreport.ItemPPTP).Classification != "" || len(none.NonCompliant) != 0 {
		t.Errorf("nothing found, but classified %q with findings %v", none.Of(pptpreport.PartPPTP, pptpreport.ItemPPTP).Classification, none.NonCompliant)
	}
}
