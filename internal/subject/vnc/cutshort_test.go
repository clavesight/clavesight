package vnc

import (
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/connect/connecttest"
)

// TestReasonGiven: wherever a conversation stops, by the server hanging up or
// by being unable to send, the report says so.
func TestReasonGiven(t *testing.T) {
	const greeting = "RFB 003.008\n"
	for name, c := range map[string]struct {
		says   string // up to the last byte the scan reads
		writes int    // how many times it writes
	}{
		"version 3.3": {"RFB 003.003\n\x00\x00\x00\x02", 1},
		"a password":  {greeting + "\x01\x02", 1},
		// Two subtypes, both without a certificate.
		"VeNCrypt": {greeting + "\x01\x13" + "\x00\x02" + "\x00" + "\x02\x00\x00\x01\x00\x00\x00\x01\x02", 3},
	} {
		scan := func(server *connecttest.Server) (*netreport.Server, string) {
			report := &netreport.Server{}
			Subject{}.Scan(report, subject.ScanTarget{Address: "made.up:5900", Via: server})
			return report, strings.Join(report.VNC.Problems, "\n")
		}
		for length := range len(c.says) {
			if report, problems := scan(&connecttest.Server{Says: []string{c.says[:length]}}); !strings.Contains(problems, "EOF") || len((Subject{}).Incomplete(report)) != 1 {
				t.Errorf("%s, after %q: %q", name, c.says[:length], problems)
			}
		}
		for writes := range c.writes {
			if writes == 0 {
				writes = -1
			}
			if _, problems := scan(&connecttest.Server{Says: []string{c.says}, Writes: writes}); !strings.Contains(problems, connecttest.ErrWrite.Error()) {
				t.Errorf("%s, %d messages sent: %q", name, writes, problems)
			}
		}
		server := &connecttest.Server{Says: []string{c.says}, Writes: c.writes}
		if report, problems := scan(server); problems != "" || len(report.VNC.SecurityTypes) == 0 {
			t.Errorf("%s, in full: %q, types %v", name, problems, report.VNC.SecurityTypes)
		}
		if conn := server.Conns[0]; len(server.Conns) != 1 || !conn.Closed || conn.Deadline.IsZero() || server.Timeouts[0] != 5*time.Second {
			t.Errorf("%s: %d connections, closed %v, timeouts %v", name, len(server.Conns), conn.Closed, server.Timeouts)
		}
	}

	server := &connecttest.Server{}
	report, _ := (&Scanner{Via: server, Timeout: time.Minute}).Scan()
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], connecttest.ErrDial.Error()) || server.Timeouts[0] != time.Minute {
		t.Errorf("cannot connect: %q, timeouts %v", report.Problems, server.Timeouts)
	}
	if (Subject{}).Incomplete(&netreport.Server{}) != nil {
		t.Error("no VNC report, but incomplete")
	}
}

// TestHandshakeStops: the server agrees to a type with a certificate, or does
// not get that far.
func TestHandshakeStops(t *testing.T) {
	list := "RFB 003.008\n\x01\x13\x00\x02\x00\x01\x00\x00\x01\x05"
	for name, server := range map[string]*connecttest.Server{
		"no answer":      {Says: []string{list}},
		"cannot ask":     {Says: []string{list + "\x01"}, Writes: 3},
		"hangs up on us": {Says: []string{list + "\x01"}},
	} {
		want := "EOF"
		if server.Writes > 0 {
			want = connecttest.ErrWrite.Error()
		}
		report, throughTLS := (&Scanner{Via: server}).Scan()
		if throughTLS != nil || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "the TLS handshake inside VeNCrypt failed") || !strings.Contains(report.Problems[0], want) {
			t.Errorf("%s: %q", name, report.Problems)
		}
	}
}

// TestSizes: the size of the key or group is asked for on a second
// connection, which is closed, and one that cannot be read is no size at all.
func TestSizes(t *testing.T) {
	const offers = "RFB 003.008\n\x01"
	for _, c := range []struct {
		name, first, second string
		id                  int
		sent                string
		bits                int
		problem             string
	}{
		{"RSA key", offers + "\x05", offers + "\x05\x00\x00\x08\x00", 5, "RFB 003.008\n\x05", 2048, ""},
		{"RSA key cut short", offers + "\x05", offers + "\x05\x00\x00\x08", 5, "RFB 003.008\n\x05", 0, "EOF"},
		{"Apple's group", offers + "\x1e", offers + "\x1e\x00\x02\x00\x80", 30, "RFB 003.008\n\x1e", 1024, ""},
		{"Apple's group cut short", offers + "\x1e", offers + "\x1e\x00\x02\x00", 30, "RFB 003.008\n\x1e", 0, "EOF"},
		{"version 3.3, where the server has chosen", "RFB 003.003\n\x00\x00\x00\x05", "RFB 003.003\n\x00\x00\x00\x05\x00\x00\x0c\x00", 5, "RFB 003.003\n", 3072, ""},
		{"second connection refused", offers + "\x05", "RFB 003.008\n\x00\x00\x00\x00\x04busy", 5, "RFB 003.008\n", 0, "refused the connection: busy"},
	} {
		server := &connecttest.Server{Says: []string{c.first, c.second}}
		report, _ := (&Scanner{Via: server}).Scan()
		problems := strings.Join(report.Problems, "\n")
		if len(report.SecurityTypes) != 1 || len(server.Conns) != 2 {
			t.Fatalf("%s: %d types, %d connections", c.name, len(report.SecurityTypes), len(server.Conns))
		}
		got, plain := report.SecurityTypes[0], vncreport.DescribeType(byte(c.id))
		if int(got.KeyBits) != c.bits || (len(got.Primitives) > len(plain.Primitives)) != (c.bits > 0) {
			t.Errorf("%s: %d bits, building blocks %q", c.name, got.KeyBits, got.Primitives)
		}
		if (problems == "") != (c.problem == "") || !strings.Contains(problems, c.problem) {
			t.Errorf("%s: %q", c.name, problems)
		}
		if conn := server.Conns[1]; !conn.Closed || conn.Sent.String() != c.sent {
			t.Errorf("%s: closed %v, sent %q", c.name, conn.Closed, conn.Sent.String())
		}
	}
}
