package estate

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/host/hostscan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
	"github.com/clavesight/clavesight/results"
	"github.com/clavesight/clavesight/scanner"
)

// tlsReport is a TLS scan accepting the given version and TLS 1.3 group.
func tlsReport(version, group, primitive string) *tlsscan.Report {
	report := &tlsscan.Report{ProtocolVersions: []tlsscan.VersionReport{{Version: version, Supported: true}}}
	if group != "" {
		report.KeyExchange.TLS13Groups = []tlsscan.GroupReport{{Name: group, Primitives: []string{primitive}}}
	}
	return report
}

func server(host, address string, report scanner.Report) results.Record {
	report.Target = scanner.Target{Host: host, Port: "443", IPAddress: address}
	return results.Record{Kind: results.KindServer, MachineID: "scanner", Server: &report}
}

func testReport() *Report {
	old := tlsReport("TLS 1.2", "", "")
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	draft := tlsReport("TLS 1.3", "X25519Kyber768Draft00", "Kyber-draft")
	// Names come from the machines scanned, so they may be hostile.
	hostile := &sshscan.Report{KeyExchange: []sshscan.AlgorithmReport{{Name: "<script>alert(1)</script>\x1b[2J", Primitives: []string{"ML-KEM-768"}}}}
	servers := []results.Record{
		server("ready.example", "192.0.2.1", scanner.Report{TLS: ready}),
		server("draft.example", "192.0.2.2", scanner.Report{TLS: draft}),
		server("=old.example", "192.0.2.3", scanner.Report{TLS: old}),
		server("sql.example", "192.0.2.4", scanner.Report{TLS: old, TLSStrict: ready}),
		server("ssh.example", "192.0.2.5", scanner.Report{SSH: hostile}),
		server("front.example", "192.0.2.6", scanner.Report{TLS: ready,
			RedirectScan: &scanner.Report{TLS: old, Target: scanner.Target{Host: "back.example", Port: "443"}}}),
		server("web.example", "192.0.2.7", scanner.Report{TLS: ready,
			QUICScan: &scanner.Report{TLS: old, Target: scanner.Target{Host: "web.example", Port: "8443", IPAddress: "192.0.2.7"}}}),
	}
	hosts := []results.Record{{Kind: results.KindHost, MachineID: "one", Host: &hostscan.Report{
		Machine: hostscan.Machine{HostName: "box", Addresses: []string{"192.0.2.3"}},
		PQReadiness: &hostscan.PQReadiness{TLS: hostscan.ReadyNo, SSH: hostscan.ReadyYes, Parts: []hostscan.PQPart{
			{Protocol: "TLS", What: "OpenSSL 1.1.1", PostQuantum: hostscan.ReadyNo, Why: "too old"},
			{Protocol: "SSH", What: "OpenSSH", PostQuantum: hostscan.ReadyYes, Why: "fine"},
		}},
	}}}
	return Build(servers, nil, hosts, []string{"gone.example port 443: refused"}, "results.jsonl")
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

func TestOutputsAreSafe(t *testing.T) {
	report := testReport()
	var csv, html strings.Builder
	for _, err := range []error{WriteCSV(&csv, report), WriteHTML(&html, report)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(csv.String(), "'=old.example") {
		t.Error("the CSV allows a formula")
	}
	if strings.Contains(html.String(), "<script>alert") {
		t.Error("the page does not escape names")
	}
}

// TestCertificatesAreInformation: a machine's certificates are listed under
// it and never change its answer or its reasons.
func TestCertificatesAreInformation(t *testing.T) {
	host := &hostscan.Report{
		Machine: hostscan.Machine{HostName: "web"},
		PQReadiness: &hostscan.PQReadiness{TLS: hostscan.ReadyYes, SSH: hostscan.ReadyYes, Certificates: hostscan.ReadyNo,
			Parts: []hostscan.PQPart{
				{Protocol: "TLS", What: "OpenSSL 3.5", PostQuantum: hostscan.ReadyYes, Why: "has ML-KEM"},
				{Protocol: "Certificate", What: "web.example (private key: key file)", PostQuantum: hostscan.ReadyNo,
					Why: "key RSA 2048 classical", Use: hostscan.UseListening, UsedBy: "nginx"},
				{Protocol: "Certificate", What: "old.example", PostQuantum: hostscan.ReadyNo, Why: "key RSA 2048 classical",
					Use: hostscan.UseNotSeen, UsedBy: "Apache"},
			}},
	}
	report := Build(nil, nil, []results.Record{{Kind: results.KindHost, MachineID: "w", Host: host}}, nil, "results.jsonl")
	machine := report.Machines[0]
	if machine.Answer != Yes {
		t.Errorf("answer %s: certificates changed it", machine.Answer)
	}
	if machine.Certificates != hostscan.ReadyNo || len(machine.CertificateLines) != 2 {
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
	var csv, html strings.Builder
	WriteCSV(&csv, report)
	WriteHTML(&html, report)
	for name, output := range map[string]string{"csv": csv.String(), "html": html.String()} {
		if !strings.Contains(output, "web.example") {
			t.Errorf("%s lacks the certificate", name)
		}
	}
}

func TestQUICScannedTwiceHasOneLine(t *testing.T) {
	// A list made by nmap-to-list has both "web.example 443" (whose web
	// server advertises HTTP/3, so its QUIC is scanned too) and
	// "web.example 443 protocol=quic". The QUIC service gets one line.
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	advertised := &scanner.Report{Protocol: scanner.ProtocolQUIC, TLS: ready,
		Target: scanner.Target{Host: "web.example", Port: "443", IPAddress: "192.0.2.7"}}
	servers := []results.Record{
		server("web.example", "192.0.2.7", scanner.Report{Protocol: scanner.ProtocolTLS, TLS: ready, QUICScan: advertised}),
		server("web.example", "192.0.2.7", scanner.Report{Protocol: scanner.ProtocolQUIC, TLS: ready}),
	}
	names := []string{}
	for _, item := range Build(servers, nil, nil, nil, "results.jsonl").Servers {
		names = append(names, item.Name)
	}
	if len(names) != 2 || strings.Count(strings.Join(names, "|"), "QUIC") != 1 {
		t.Errorf("lines: %q, want the TCP server and one QUIC line", names)
	}

	// On another site it is another service, so both stay.
	servers[1].Site = "london"
	if count := len(Build(servers, nil, nil, nil, "results.jsonl").Servers); count != 3 {
		t.Errorf("%d lines, want 3 when the separate scan is of another site", count)
	}
}
