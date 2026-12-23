package pptp

import (
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/connect/connecttest"
)

// TestReasonGiven: wherever the conversation stops, the report says why, and
// that nothing is known: neither the summary nor the readiness answer is "no".
func TestReasonGiven(t *testing.T) {
	reply := string(startReplyMessage(1, "vpn", "maker"))
	scan := func(server *connecttest.Server) *netreport.Server {
		report := &netreport.Server{}
		Subject{}.Scan(report, subject.ScanTarget{Address: "made.up:1723", Via: server})
		return report
	}
	check := func(name, want string, server *connecttest.Server) {
		t.Helper()
		report := scan(server)
		if problems := strings.Join(report.PPTP.Problems, "\n"); report.PPTP.ServerDetected || !strings.Contains(problems, want) {
			t.Errorf("%s: %q, want %q", name, problems, want)
		}
		if len((Subject{}).Incomplete(report)) != 1 {
			t.Errorf("%s: not said to be incomplete", name)
		}
		if got := (Subject{}).Summary(report).KeyExchange.State; got != judgement.Unknown {
			t.Errorf("%s: summary %q", name, got)
		}
		if got := (Subject{}).Readiness(report); got.Answer != hostreport.ReadyUnknown {
			t.Errorf("%s: answer %+v", name, got)
		}
	}
	check("cannot connect", connecttest.ErrDial.Error(), &connecttest.Server{})
	check("cannot send", connecttest.ErrWrite.Error(), &connecttest.Server{Says: []string{reply}, Writes: -1})
	for length := range len(reply) {
		check(reply[:length], "EOF", &connecttest.Server{Says: []string{reply[:length]}})
	}

	server := &connecttest.Server{Says: []string{reply}}
	report := scan(server)
	if !report.PPTP.ServerDetected || len(report.PPTP.Problems) != 0 || len(report.PPTP.Notes) != 3 {
		t.Errorf("in full: %+v", report.PPTP)
	}
	if got := (Subject{}).Readiness(report); got.Answer != hostreport.ReadyNo {
		t.Errorf("in full: answer %+v", got)
	}
	if conn := server.Conns[0]; !conn.Closed || conn.Deadline.IsZero() || server.Timeouts[0] != 5*time.Second {
		t.Errorf("closed %v, deadline %v, usual timeout %v", conn.Closed, conn.Deadline, server.Timeouts)
	}
	if sent := server.Conns[0].Sent.String(); sent != string(buildStartRequest())+string(buildStopRequest()) {
		t.Errorf("sent % x", sent)
	}
	(&Scanner{Via: server, Timeout: time.Minute}).Scan()
	if server.Timeouts[1] != time.Minute {
		t.Errorf("timeout %v", server.Timeouts[1])
	}
	if (Subject{}).Incomplete(&netreport.Server{}) != nil {
		t.Error("no PPTP report, but incomplete")
	}
}
