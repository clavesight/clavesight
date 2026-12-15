package policy_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
)

// madeUp is a server subject that exists only for this test. It gives just
// the methods the policy calls; the rest of subject.Server comes from the
// embedded interface, which is left empty.
type madeUp struct{ subject.Server }

func (madeUp) Name() string                   { return "made-up" }
func (madeUp) Present(*netreport.Server) bool { return true }

func (madeUp) Judge(_ *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	f.Note("Made-up protocol", "old", c.Classify("made-up", "old", []string{"MD5"}))
}

// TestPolicyJudgesTheSubjectsItIsGiven checks that the policy works with
// whatever subjects it is handed, without knowing any of them.
func TestPolicyJudgesTheSubjectsItIsGiven(t *testing.T) {
	p := policy.Default(subject.Set{Servers: []subject.Server{madeUp{}}})
	got := p.JudgeServer(&netreport.Server{}).Of("made-up").NonCompliant
	if len(got) != 1 {
		t.Errorf("non-compliant = %q, want the one finding", got)
	}
}
