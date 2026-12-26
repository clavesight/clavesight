package estate

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// tlsReport is a TLS scan accepting the given version and TLS 1.3 group.
func tlsReport(version, group, primitive string) *tlsreport.Report {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: version, Supported: true}}}
	if group != "" {
		kind := "classical"
		if primitive == "ML-KEM-768" {
			kind = "hybrid post-quantum (ML-KEM + elliptic curve)" // as a scan types it
		}
		report.KeyExchange.TLS13Groups = []tlsreport.GroupReport{{Name: group, Type: kind, Primitives: []string{primitive}}}
	}
	return report
}

func server(host, address string, report netreport.Server) results.Record {
	report.Target = netreport.Target{Host: host, Port: 443, IPAddress: address}
	return results.Record{Kind: results.KindServer, MachineID: "scanner", Server: &report}
}

func testReport() *Report {
	old := tlsReport("TLS 1.2", "", "")
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	draft := tlsReport("TLS 1.3", "X25519Kyber768Draft00", "Kyber-draft")
	// Names come from the machines scanned, so they may be hostile.
	hostile := &sshreport.Report{KeyExchange: []sshreport.AlgorithmReport{{Name: "<script>alert(1)</script>\x1b[2J", Primitives: []string{"ML-KEM-768"}}}}
	servers := []results.Record{
		server("ready.example", "192.0.2.1", netreport.Server{TLS: ready}),
		server("draft.example", "192.0.2.2", netreport.Server{TLS: draft}),
		server("=old.example", "192.0.2.3", netreport.Server{TLS: old}),
		server("sql.example", "192.0.2.4", netreport.Server{StartTLS: netreport.StartTLSMSSQL, TLS: old, MSSQLStrict: ready}),
		server("ssh.example", "192.0.2.5", netreport.Server{SSH: hostile}),
		server("front.example", "192.0.2.6", netreport.Server{TLS: ready,
			RedirectScan: &netreport.Server{TLS: old, Target: netreport.Target{Host: "back.example", Port: 443}}}),
		server("web.example", "192.0.2.7", netreport.Server{TLS: ready,
			QUICScan: &netreport.Server{Protocol: netreport.ProtocolQUIC, TLS: old, Target: netreport.Target{Host: "web.example", Port: 8443, IPAddress: "192.0.2.7"}}}),
	}
	hosts := []results.Record{{Kind: results.KindHost, MachineID: "one", Host: &hostreport.Report{
		Machine: hostreport.Machine{HostName: "box", Addresses: []string{"192.0.2.3"}},
		PQReadiness: &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyNo, hostreport.AnswerSSH, hostreport.ReadyYes), Parts: []hostreport.PQPart{
			{Protocol: "TLS", What: "OpenSSL 1.1.1", PostQuantum: hostreport.ReadyNo, Why: "too old"},
			{Protocol: "SSH", What: "OpenSSH", PostQuantum: hostreport.ReadyYes, Why: "fine"},
		}},
	}}}
	return Build(list.All(), servers, nil, hosts, []string{"gone.example port 443: refused"}, "results.jsonl")
}

func TestBuild(t *testing.T) {
	report := testReport()
	got := map[string]string{}
	for _, item := range report.Servers {
		got[strings.Split(item.Name, " ")[0]] = item.Answer
	}
	for name, want := range map[string]string{
		"ready.example:443": Yes, "draft.example:443": No, "=old.example:443": No,
		"sql.example:443": Partly, "ssh.example:443": Yes, "front.example:443": Yes, "back.example:443": No,
		"web.example:443": Yes, "web.example:8443": No, // its HTTP/3 service
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	for _, item := range report.Servers {
		if item.Record == nil {
			t.Errorf("%s: no record to report on in full", item.Name)
		}
	}
	// The web server and its HTTP/3 service, each with its own answer.
	web := map[string]string{}
	for _, item := range report.Servers {
		if strings.HasPrefix(item.Name, "web.example") {
			web[item.Name] = item.KeyExchange()
		}
	}
	if len(web) != 2 || web["web.example:443"] != "PQ only" || web["web.example:8443 over QUIC"] != "No PQ" {
		t.Errorf("the web server and its HTTP/3 service: %v", web)
	}
	// The HTTP/3 line comes first, as it is worse, but the full report is that
	// of the web server, and there is one of it.
	named := []string{}
	for _, item := range report.Reports() {
		if strings.HasPrefix(item.Name, "web.example") {
			named = append(named, item.Name)
		}
	}
	if len(named) != 1 || named[0] != "web.example:443" {
		t.Errorf("full reports: %q", named)
	}
	if report.Servers[0].Answer != No {
		t.Error("the servers without post-quantum should come first")
	}
	machine := report.Machines[0]
	if machine.Answer != Partly || len(machine.Reasons) != 1 || len(machine.Serves) != 1 {
		t.Errorf("machine: %+v", machine)
	}
}

// TestCertificatesAreInformation: a machine's certificates are listed under
// it and never change its answer or its reasons.
func TestCertificatesAreInformation(t *testing.T) {
	host := &hostreport.Report{
		Machine: hostreport.Machine{HostName: "web"},
		PQReadiness: &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyYes, hostreport.AnswerSSH, hostreport.ReadyYes, hostreport.AnswerCertificate, hostreport.ReadyNo),
			Parts: []hostreport.PQPart{
				{Protocol: "TLS", What: "OpenSSL 3.5", PostQuantum: hostreport.ReadyYes, Why: "has ML-KEM"},
				{Protocol: "Certificate", What: "web.example (private key: key file)", PostQuantum: hostreport.ReadyNo,
					Why: "key RSA 2048 classical", Use: hostreport.UseListening, Programs: []string{"nginx"}},
				{Protocol: "Certificate", What: "old.example", PostQuantum: hostreport.ReadyNo, Why: "key RSA 2048 classical",
					Use: hostreport.UseNotSeen, Programs: []string{"Apache"}},
			}},
	}
	report := Build(list.All(), nil, nil, []results.Record{{Kind: results.KindHost, MachineID: "w", Host: host}}, nil, "results.jsonl")
	machine := report.Machines[0]
	if machine.Answer != Yes {
		t.Errorf("answer %s: certificates changed it", machine.Answer)
	}
	if machine.AnswerFor(hostreport.AnswerCertificate) != hostreport.ReadyNo || len(machine.CertificateLines) != 2 {
		t.Fatalf("certificates: %q %v", machine.AnswerFor(hostreport.AnswerCertificate), machine.CertificateLines)
	}
	if !strings.Contains(machine.CertificateLines[0], "[used by nginx, running]") ||
		!strings.Contains(machine.CertificateLines[1], "[named by Apache, not running]") {
		t.Errorf("lines: %v", machine.CertificateLines)
	}
	for _, reason := range machine.Reasons {
		if strings.Contains(reason, "Certificate") {
			t.Errorf("a certificate is among the reasons: %q", reason)
		}
	}
}

// TestQUICScannedTwice: a list made by nmap-to-list has both "web.example 443"
// (whose web server advertises HTTP/3, so its QUIC is scanned too) and
// "web.example 443 protocol=quic". They are one service, so it has one line,
// from the newest scan.
func TestQUICScannedTwice(t *testing.T) {
	ready, old := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768"), tlsReport("TLS 1.3", "x25519", "X25519")
	quic := func(tls *tlsreport.Report) netreport.Server {
		return netreport.Server{Protocol: netreport.ProtocolQUIC, TLS: tls}
	}
	early, late := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name       string
		web, alone time.Time
		want       string
	}{
		{"advertised, scanned again since", early, late, "No PQ"},
		{"on its own, scanned again since", late, early, "PQ only"},
		{"at the same time", early, early, "No PQ"},
	} {
		alone := server("web.example", "192.0.2.7", quic(old))
		advertised := server("web.example", "192.0.2.7", quic(ready)).Server
		web := server("web.example", "192.0.2.7", netreport.Server{Protocol: netreport.ProtocolTLS, TLS: ready, QUICScan: advertised})
		web.SavedAt, alone.SavedAt = c.web, c.alone
		lines := []string{}
		for _, item := range Build(list.All(), []results.Record{web, alone}, nil, nil, nil, "r").Servers {
			if strings.Contains(item.Name, "QUIC") {
				lines = append(lines, item.KeyExchange())
			}
		}
		if len(lines) != 1 || lines[0] != c.want {
			t.Errorf("%s: %q, want %q", c.name, lines, c.want)
		}
	}
}

// TestAnswersAreTheSummarys: the three answers of a line are the words of the
// result's own summary, so the overview and the report cannot disagree.
func TestAnswersAreTheSummarys(t *testing.T) {
	subjects := list.All()
	report := &netreport.Server{TLS: tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")}
	item := Build(subjects, []results.Record{server("web.example", "192.0.2.7", *report)}, nil, nil, nil, "r").Servers[0]
	summary := subjects.ServerSummary(report)
	for name, pair := range map[string][2]string{
		"harvest now":  {item.KeyExchange(), summary.KeyExchange.State},
		"certificate":  {item.Proof(), summary.Certificate.State},
		"pq_readiness": {item.Overall(), summary.Status.State},
	} {
		if pair[0] == "" || !strings.HasPrefix(pair[1], pair[0]) {
			t.Errorf("%s: the line has %q, the summary %q", name, pair[0], pair[1])
		}
	}
}

// TestOverviewSaysWhatIsNotTrusted: the overview carries what its records were
// judged with, and an empty list, never null, when that is everything.
func TestOverviewSaysWhatIsNotTrusted(t *testing.T) {
	record := results.Record{Kind: results.KindServer, Server: &netreport.Server{}}
	if got := Build(list.All(), []results.Record{record}, nil, nil, nil, "x").DoNotTrust; got == nil || len(got) != 0 {
		t.Errorf("got %#v, want an empty list", got)
	}
	want := []policyinfo.Untrusted{{Name: "lattice", Reason: "weakened"}}
	record.Server.Trust = judgement.NewTrust(want)
	if got := Build(list.All(), []results.Record{record}, nil, nil, nil, "x").DoNotTrust; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
