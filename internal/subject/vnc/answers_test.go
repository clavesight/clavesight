package vnc

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
)

// TestAnswers has a server of each kind. The TLS that the scan examined is
// VeNCrypt with a certificate; every other security type is another way in.
// The summary's word and the readiness answer must agree on which those are.
func TestAnswers(t *testing.T) {
	tls := func(groups ...string) *tlsreport.Report {
		report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}}
		for _, name := range groups {
			_, primitives, _ := tlsreport.GroupByName(name)
			report.KeyExchange.TLS13Groups = append(report.KeyExchange.TLS13Groups, tlsreport.GroupReport{Name: name, Primitives: primitives})
		}
		// The groups are in the server's own order, so its choice is known.
		report.KeyExchange.TLS13GroupsPreference = tlsreport.PreferenceServer
		return report
	}
	veNCrypt, x509 := vncreport.DescribeType(19), vncreport.DescribeSubtype(261)
	for _, c := range []struct {
		name   string
		types  []vncreport.TypeReport
		tls    *tlsreport.Report
		word   string
		answer string
		says   string // part of the answer's reason
	}{
		{"nothing read", nil, nil, judgement.Unknown, hostreport.ReadyUnknown, "could not be listed"},
		{"a password only", []vncreport.TypeReport{vncreport.DescribeType(2)}, nil, judgement.NoPQ, hostreport.ReadyNo, ""},
		{"anonymous TLS only", []vncreport.TypeReport{veNCrypt, vncreport.DescribeSubtype(258)}, nil, judgement.NoPQ, hostreport.ReadyNo, ""},
		{"TLS whose handshake failed", []vncreport.TypeReport{veNCrypt, x509}, nil, judgement.Unknown, hostreport.ReadyUnknown, "handshake failed"},
		{"the same, the first and last kinds", []vncreport.TypeReport{vncreport.DescribeSubtype(260), vncreport.DescribeSubtype(262)}, nil, judgement.Unknown, hostreport.ReadyUnknown, "handshake failed"},
		{"the same, beside a password", []vncreport.TypeReport{vncreport.DescribeType(2), x509}, nil, judgement.Unknown, hostreport.ReadyUnknown, "handshake failed"},
		{"a kind of VeNCrypt not known", []vncreport.TypeReport{vncreport.DescribeSubtype(263)}, nil, judgement.NoPQ, hostreport.ReadyNo, ""},
		{"TLS with a certificate only", []vncreport.TypeReport{veNCrypt, x509}, tls("X25519MLKEM768"), judgement.PQOnly, hostreport.ReadyYes, ""},
		{"and classical groups", []vncreport.TypeReport{veNCrypt, x509}, tls("X25519MLKEM768", "x25519"), judgement.PQWithFallback, hostreport.ReadyYes, ""},
		{"and UltraVNC's markers", []vncreport.TypeReport{veNCrypt, x509, vncreport.DescribeType(116), vncreport.DescribeType(117)}, tls("X25519MLKEM768"), judgement.PQOnly, hostreport.ReadyYes, ""},
		{"and RSA-AES", []vncreport.TypeReport{veNCrypt, x509, vncreport.DescribeType(5)}, tls("X25519MLKEM768"), judgement.PQWithFallback, hostreport.ReadyPartly, "without it: RSA-AES"},
		{"and anonymous TLS", []vncreport.TypeReport{veNCrypt, x509, vncreport.DescribeSubtype(258)}, tls("X25519MLKEM768"), judgement.PQWithFallback, hostreport.ReadyPartly, "without it: VeNCrypt TLSVnc"},
		{"and a password only", []vncreport.TypeReport{veNCrypt, x509, vncreport.DescribeType(2)}, tls("X25519MLKEM768"), judgement.EncryptionOptional, hostreport.ReadyPartly, "without it: VNC password"},
		{"classical TLS", []vncreport.TypeReport{veNCrypt, x509}, tls("x25519"), judgement.NoPQ, hostreport.ReadyNo, ""},
	} {
		report := &netreport.Server{VNC: &vncreport.Report{SecurityTypes: c.types}, TLS: c.tls}
		if got := (Subject{}).Summary(report).KeyExchange; got.State != c.word {
			t.Errorf("%s: %q, want %q", c.name, got, c.word)
		}
		if got := (Subject{}).Readiness(report); got.Answer != c.answer || !strings.Contains(got.Why, c.says) {
			t.Errorf("%s: answer %q (%s), want %q with %q", c.name, got.Answer, got.Why, c.answer, c.says)
		}
	}
}

// TestNoReport: a report with no VNC part has nothing incomplete.
func TestNoReport(t *testing.T) {
	if (Subject{}).Incomplete(&netreport.Server{}) != nil {
		t.Error("no VNC report, but incomplete")
	}
}

// TestTypesNotListed: VeNCrypt was offered, but not what is inside it.
func TestTypesNotListed(t *testing.T) {
	report := &netreport.Server{VNC: &vncreport.Report{SecurityTypes: []vncreport.TypeReport{vncreport.DescribeType(2)}, Problems: []string{"another", vncreport.SubtypesProblem + ": EOF"}}}
	if got := (Subject{}).Summary(report).KeyExchange.State; got != judgement.Unknown {
		t.Errorf("summary %q", got)
	}
	if got := (Subject{}).Readiness(report); got.Answer != hostreport.ReadyUnknown || !strings.Contains(got.Why, "could not be listed") {
		t.Errorf("answer %+v", got)
	}
	report.VNC.Problems = []string{"another"}
	if got := (Subject{}).Readiness(report); got.Answer != hostreport.ReadyNo {
		t.Errorf("with another problem: %+v", got)
	}
}

// TestRefusedSummary: a server that turned the scan away is said to have done so.
func TestRefusedSummary(t *testing.T) {
	report := &netreport.Server{VNC: &vncreport.Report{Problems: []string{vncreport.RefusedProblem + ": Too many security failures"}}}
	if got := (Subject{}).Summary(report).KeyExchange; got.State != judgement.Unknown || got.Reason != "the server refused the connection" {
		t.Errorf("%+v", got)
	}
}
