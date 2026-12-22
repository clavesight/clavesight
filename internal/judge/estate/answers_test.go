package estate_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/stackanswers"
)

// madeUp is a host subject with an answer of its own. Only ReadinessAnswer is
// used here, so the rest of subject.Host is left to the embedded nil.
type madeUp struct {
	subject.Host
	answer subject.MachineAnswer
}

func (m madeUp) ReadinessAnswer() subject.MachineAnswer { return m.answer }

// TestAnswerOfAMadeUpSubject: a new check with an answer of its own reaches
// the readiness report without a change to this package, and counts in the
// machine's answer only if it is about recorded traffic.
func TestAnswerOfAMadeUpSubject(t *testing.T) {
	for _, harvestNow := range []bool{true, false} {
		own := subject.MachineAnswer{Protocol: "Tinc", Label: "Tinc", HarvestNow: harvestNow}
		readiness := &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyYes, hostreport.AnswerSSH, hostreport.ReadyNone),
			Parts: []hostreport.PQPart{{Protocol: "Tinc", What: "tinc network", PostQuantum: hostreport.ReadyNo, Why: "made up"}}}
		readiness.Answers.Set(own.With(hostreport.ReadyNo))
		record := results.Record{Host: &hostreport.Report{PQReadiness: readiness}}

		report := estate.Build(subject.Set{Hosts: []subject.Host{stackanswers.NewTLS(), stackanswers.NewSSH(), madeUp{answer: own}}}, nil, nil, []results.Record{record}, nil, "test")
		machine := report.Machines[0]

		want := estate.Yes
		if harvestNow {
			want = estate.Partly // TLS ready, this one not
		}
		if machine.Answer != want || machine.AnswerFor("Tinc") != hostreport.ReadyNo {
			t.Errorf("harvestNow %v: answer %q, its own %q", harvestNow, machine.Answer, machine.AnswerFor("Tinc"))
		}
		// TLS and SSH are shown on their own, so only the made-up one is here.
		if len(report.Answers) != 1 || report.Answers[0].Label != "Tinc" {
			t.Errorf("the report lacks the answer's label: %+v", report.Answers)
		}
	}
}
