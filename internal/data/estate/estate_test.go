package estate

import (
	"github.com/clavesight/clavesight/internal/subject/list"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/scan/scanner"
)

// tlsReport is a TLS scan accepting the given version and TLS 1.3 group.
func tlsReport(version, group, primitive string) *tlsreport.Report {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: version, Supported: true}}}
	if group != "" {
		report.KeyExchange.TLS13Groups = []tlsreport.GroupReport{{Name: group, Primitives: []string{primitive}}}
	}
	return report
}

func server(host, address string, report netreport.Server) results.Record {
	report.Target = netreport.Target{Host: host, Port: "443", IPAddress: address}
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
		server("sql.example", "192.0.2.4", netreport.Server{StartTLS: netreport.StartTLSMSSQL, TLS: old, TLSStrict: ready}),
		server("ssh.example", "192.0.2.5", netreport.Server{SSH: hostile}),
		server("front.example", "192.0.2.6", netreport.Server{TLS: ready,
			RedirectScan: &netreport.Server{TLS: old, Target: netreport.Target{Host: "back.example", Port: "443"}}}),
		server("web.example", "192.0.2.7", netreport.Server{TLS: ready,
			QUICScan: &netreport.Server{TLS: old, Target: netreport.Target{Host: "web.example", Port: "8443", IPAddress: "192.0.2.7"}}}),
	}
	hosts := []results.Record{{Kind: results.KindHost, MachineID: "one", Host: &hostreport.Report{
		Machine: hostreport.Machine{HostName: "box", Addresses: []string{"192.0.2.3"}},
		PQReadiness: &hostreport.PQReadiness{TLS: hostreport.ReadyNo, SSH: hostreport.ReadyYes, Parts: []hostreport.PQPart{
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
		// A web server and the QUIC service it advertised: a line each.
		"web.example:443": Yes,
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	quicLine := false
	for _, item := range report.Servers {
		if item.Name == "web.example:443, QUIC on UDP port 8443" {
			quicLine = item.Answer == No
		}
	}
	if !quicLine {
		t.Error("the QUIC service should have its own line, not ready")
	}
	if report.Servers[0].Answer != No {
		t.Error("the servers that are not ready should come first")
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
		PQReadiness: &hostreport.PQReadiness{TLS: hostreport.ReadyYes, SSH: hostreport.ReadyYes, Certificates: hostreport.ReadyNo,
			Parts: []hostreport.PQPart{
				{Protocol: "TLS", What: "OpenSSL 3.5", PostQuantum: hostreport.ReadyYes, Why: "has ML-KEM"},
				{Protocol: "Certificate", What: "web.example (private key: key file)", PostQuantum: hostreport.ReadyNo,
					Why: "key RSA 2048 classical", Use: hostreport.UseListening, UsedBy: "nginx"},
				{Protocol: "Certificate", What: "old.example", PostQuantum: hostreport.ReadyNo, Why: "key RSA 2048 classical",
					Use: hostreport.UseNotSeen, UsedBy: "Apache"},
			}},
	}
	report := Build(list.All(), nil, nil, []results.Record{{Kind: results.KindHost, MachineID: "w", Host: host}}, nil, "results.jsonl")
	machine := report.Machines[0]
	if machine.Answer != Yes {
		t.Errorf("answer %s: certificates changed it", machine.Answer)
	}
	if machine.Certificates != hostreport.ReadyNo || len(machine.CertificateLines) != 2 {
		t.Fatalf("certificates: %q %v", machine.Certificates, machine.CertificateLines)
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

func TestQUICScannedTwiceHasOneLine(t *testing.T) {
	// A list made by nmap-to-list has both "web.example 443" (whose web
	// server advertises HTTP/3, so its QUIC is scanned too) and
	// "web.example 443 protocol=quic". The QUIC service gets one line.
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	advertised := &netreport.Server{Protocol: netreport.ProtocolQUIC, TLS: ready,
		Target: netreport.Target{Host: "web.example", Port: "443", IPAddress: "192.0.2.7"}}
	servers := []results.Record{
		server("web.example", "192.0.2.7", netreport.Server{Protocol: scanner.ProtocolTLS, TLS: ready, QUICScan: advertised}),
		server("web.example", "192.0.2.7", netreport.Server{Protocol: netreport.ProtocolQUIC, TLS: ready}),
	}
	names := []string{}
	for _, item := range Build(list.All(), servers, nil, nil, nil, "results.jsonl").Servers {
		names = append(names, item.Name)
	}
	if len(names) != 2 || strings.Count(strings.Join(names, "|"), "QUIC") != 1 {
		t.Errorf("lines: %q, want the TCP server and one QUIC line", names)
	}

	// On another site it is another service, so both stay.
	servers[1].Site = "london"
	if count := len(Build(list.All(), servers, nil, nil, nil, "results.jsonl").Servers); count != 3 {
		t.Errorf("%d lines, want 3 when the separate scan is of another site", count)
	}
}

// A machine says what it takes to fix it, from the parts that count towards
// its answer, and the report counts those that need only settings changed.
func TestFixes(t *testing.T) {
	part := func(answer, fix, use string) hostreport.PQPart {
		return hostreport.PQPart{Protocol: "TLS", What: "library", PostQuantum: answer, Why: "why", Fix: fix, Use: use}
	}
	for _, test := range []struct {
		name  string
		parts []hostreport.PQPart
		want  string
	}{
		{"setting", []hostreport.PQPart{part(Yes, "", ""), part(No, hostreport.FixSettings, "")}, "settings changes only"},
		{"upgrade", []hostreport.PQPart{part(No, hostreport.FixSoftware, "")}, "newer software"},
		{"both", []hostreport.PQPart{part(No, hostreport.FixSoftware, ""), part(No, hostreport.FixSettings, "")}, "settings changes and newer software"},
		{"partly told", []hostreport.PQPart{part(No, hostreport.FixSettings, ""), part(No, "", "")}, "settings changes, and more that cannot be told"},
		{"not told", []hostreport.PQPart{part(No, "", "")}, "cannot be told"},
		{"ready", []hostreport.PQPart{part(Yes, "", "")}, ""},
	} {
		report := &hostreport.Report{Machine: hostreport.Machine{HostName: "box"}}
		report.PQReadiness = &hostreport.PQReadiness{TLS: No, Parts: test.parts, Fixes: hostreport.FixKinds(test.parts)}
		got := Build(list.All(), nil, nil, []results.Record{{Kind: results.KindHost, MachineID: "one", Host: report}}, nil, "r")
		machine := got.Machines[0]
		if fix := hostreport.FixText(machine.Fixes); fix != test.want {
			t.Errorf("%s: %q, want %q", test.name, fix, test.want)
		}
		if only := SettingsOnly(got.Machines); (only == 1) != (test.name == "setting") {
			t.Errorf("%s: counted %d as settings only", test.name, only)
		}
	}
}
