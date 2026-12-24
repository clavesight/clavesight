package oracle

import (
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	oraclesubject "github.com/clavesight/clavesight/internal/subject/oracle"
	"github.com/clavesight/clavesight/internal/util/connect/connecttest"
)

// TestReasonGiven: wherever the conversation stops, the report says why, and
// that nothing is known: neither the summary nor the readiness answer is "no".
func TestReasonGiven(t *testing.T) {
	reply := refusePacket("(ERR=12514)")
	scan := func(server *connecttest.Server) *netreport.Server {
		report := &netreport.Server{}
		Scanning{}.Scan(report, protocol.Target{Address: "made.up:1521", Via: server})
		return report
	}
	check := func(name, want string, server *connecttest.Server) {
		t.Helper()
		report := scan(server)
		if problems := strings.Join(report.Oracle.Problems, "\n"); report.Oracle.ListenerDetected || !strings.Contains(problems, want) {
			t.Errorf("%s: %q, want %q", name, problems, want)
		}
		if len((oraclesubject.Subject{}).Incomplete(report)) != 1 {
			t.Errorf("%s: not said to be incomplete", name)
		}
		if got := (oraclesubject.Subject{}).Summary(report).KeyExchange.State; got != judgement.Unknown {
			t.Errorf("%s: summary %q", name, got)
		}
		if got := (oraclesubject.Subject{}).Readiness(report); got.Answer != hostreport.ReadyUnknown {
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
	if !report.Oracle.ListenerDetected || len(report.Oracle.Problems) != 0 || len(report.Oracle.Notes) != 4 {
		t.Errorf("in full: %+v", report.Oracle)
	}
	if got := (oraclesubject.Subject{}).Readiness(report); got.Answer != hostreport.ReadyNo {
		t.Errorf("in full: answer %+v", got)
	}
	if conn := server.Conns[0]; !conn.Closed || conn.Deadline.IsZero() || server.Timeouts[0] != 5*time.Second {
		t.Errorf("closed %v, deadline %v, usual timeout %v", conn.Closed, conn.Deadline, server.Timeouts)
	}
	(&Scanner{Via: server, Timeout: time.Minute}).Scan()
	if server.Timeouts[1] != time.Minute {
		t.Errorf("timeout %v", server.Timeouts[1])
	}
	if (oraclesubject.Subject{}).Incomplete(&netreport.Server{}) != nil {
		t.Error("no Oracle report, but incomplete")
	}
}
