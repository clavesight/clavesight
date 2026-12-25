package openssh

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
)

func TestRunningText(t *testing.T) {
	for want, test := range map[string]struct {
		part     hostreport.PQPart
		complete bool
	}{
		"yes, listening on 22": {hostreport.PQPart{Use: hostreport.UseListening, Programs: []string{"sshd"}, Ports: []int{22}}, true},
		"yes":                  {hostreport.PQPart{Use: hostreport.UseRunning, Programs: []string{"sshd"}}, true},
		"when somebody connects: systemd listens on 22 and starts it": {hostreport.PQPart{Use: hostreport.UseListening, Programs: []string{"systemd"}, Ports: []int{22}}, true},
		"no": {hostreport.PQPart{Use: hostreport.UseSwitchedOff}, true},
		"not seen (not every program could be looked at)": {hostreport.PQPart{Use: hostreport.UseSetToStart}, false},
		"": {hostreport.PQPart{}, true},
	} {
		test.part.Protocol, test.part.Path = hostreport.AnswerSSH, etcConfig
		report := &hostreport.Report{Running: &hostreport.RunningPrograms{Complete: test.complete}}
		readiness := &hostreport.PQReadiness{Parts: []hostreport.PQPart{{Protocol: hostreport.AnswerSSHKeys, Path: etcConfig}, test.part}}
		if got := runningText(report, readiness, opensshreport.Server{Path: etcConfig}); got != want {
			t.Errorf("%q, want %q", got, want)
		}
		if got := runningText(report, readiness, opensshreport.Server{Path: portConfig}); got != "" {
			t.Errorf("another server: %q", got)
		}
	}
	if got := runningText(&hostreport.Report{}, nil, opensshreport.Server{}); got != "" {
		t.Errorf("no answers: %q", got)
	}
}
