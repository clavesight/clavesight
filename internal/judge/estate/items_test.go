package estate

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestRedirectedServer: a server that another redirected to has a line of its
// own, named after it, and so has the HTTP/3 service it advertises; the full
// report is the first server's, once.
func TestRedirectedServer(t *testing.T) {
	ready, old := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768"), tlsReport("TLS 1.2", "", "")
	target := netreport.Target{Host: "2001:db8::2", Port: 443, IPAddress: "2001:db8::2"}
	record := server("front.example", "192.0.2.6", netreport.Server{Protocol: netreport.ProtocolTLS, TLS: ready,
		RedirectScan: &netreport.Server{Protocol: netreport.ProtocolTLS, TLS: ready, Target: target,
			QUICScan: &netreport.Server{Protocol: netreport.ProtocolQUIC, TLS: old, Target: target}}})
	report := Build(list.All(), []results.Record{record}, nil, nil, nil, "r")
	names := []string{}
	for _, item := range report.Servers {
		names = append(names, item.Name)
	}
	slices.Sort(names)
	want := []string{"[2001:db8::2]:443 (redirected from front.example:443)", "[2001:db8::2]:443 over QUIC", "front.example:443"}
	if !slices.Equal(names, want) {
		t.Errorf("got %q, want %q", names, want)
	}
	if full := report.Reports(); len(full) != 1 || full[0].Name != "front.example:443" {
		t.Errorf("full reports: %+v", full)
	}
}

// TestReportIsNamedAfterTheServerScanned: whichever of its two lines is worse,
// and so comes first.
func TestReportIsNamedAfterTheServerScanned(t *testing.T) {
	ready, old := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768"), tlsReport("TLS 1.2", "", "")
	for name, pair := range map[string][2]*netreport.Server{
		"the first is worse":  {{TLS: old}, {TLS: ready}},
		"the second is worse": {{TLS: ready}, {TLS: old}},
	} {
		pair[1].Target = netreport.Target{Host: "back.example", Port: 443}
		pair[0].RedirectScan = pair[1]
		full := Build(list.All(), []results.Record{server("front.example", "192.0.2.6", *pair[0])}, nil, nil, nil, "r").Reports()
		if len(full) != 1 || full[0].Name != "front.example:443" {
			t.Errorf("%s: %+v", name, full)
		}
	}
}

// TestReasonWithoutAPath: a part that is no file has no empty brackets.
func TestReasonWithoutAPath(t *testing.T) {
	record := results.Record{Kind: results.KindHost, Host: &hostreport.Report{PQReadiness: &hostreport.PQReadiness{
		Answers: hostreport.NewAnswers(hostreport.AnswerTLS, No), Parts: []hostreport.PQPart{{Protocol: hostreport.AnswerTLS, What: "Windows SChannel", PostQuantum: No, Why: "too old"}}}}}
	if got := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0].Reasons; !slices.Equal(got, []string{"TLS: Windows SChannel: too old"}) {
		t.Errorf("got %q", got)
	}
}

// TestOnlyQUICIsTheHTTP3Service: the web server on the same port as the HTTP/3
// service it advertised before is not taken for that service.
func TestOnlyQUICIsTheHTTP3Service(t *testing.T) {
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	quic := server("web.example", "192.0.2.7", netreport.Server{Protocol: netreport.ProtocolQUIC, TLS: ready}).Server
	day := func(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }
	web := func(at time.Time) results.Record {
		record := server("web.example", "192.0.2.7", netreport.Server{Protocol: netreport.ProtocolTLS, TLS: ready, QUICScan: quic})
		record.SavedAt = at
		return record
	}
	alone := results.Record{Kind: results.KindServer, SavedAt: day(2), Server: quic}

	for name, c := range map[string]struct {
		records []results.Record
		quicAt  time.Time
	}{
		"alone is newest":            {[]results.Record{web(day(1)), alone}, day(2)},
		"alone is newest, first":     {[]results.Record{alone, web(day(1))}, day(2)},
		"advertised is newest":       {[]results.Record{web(day(3)), alone}, day(3)},
		"two that advertise, newest": {[]results.Record{web(day(3)), alone, web(day(1))}, day(3)},
	} {
		at := []time.Time{}
		for _, item := range Build(list.All(), c.records, nil, nil, nil, "r").Servers {
			if strings.Contains(item.Name, "QUIC") {
				at = append(at, item.Checked)
			}
		}
		if len(at) != 1 || !at[0].Equal(c.quicAt) {
			t.Errorf("%s: %v, want one from %v", name, at, c.quicAt)
		}
	}
}

// TestLinks: a server or client is linked to the machine it is on, and says why
// if that cannot be told. One at this machine's own address, by name or by
// number, is on the machine that scanned it.
func TestLinks(t *testing.T) {
	ready := tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")
	host := results.Record{Kind: results.KindHost, MachineID: "scanner", Host: &hostreport.Report{Machine: hostreport.Machine{HostName: "box", Addresses: []string{"192.0.2.3"}},
		PQReadiness: &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyNo)}}}
	twin := func(id string) results.Record {
		return results.Record{Kind: results.KindHost, MachineID: id, Host: &hostreport.Report{Machine: hostreport.Machine{HostName: id, Addresses: []string{"198.51.100.1"}}}}
	}
	records := []results.Record{
		server("localhost", "", netreport.Server{TLS: ready}),
		server("me.example", "127.0.0.1", netreport.Server{TLS: ready}),
		server("far.example", "198.51.100.1", netreport.Server{TLS: ready}),
	}
	report := Build(list.All(), records, nil, []results.Record{host, twin("a"), twin("b")}, nil, "r")
	for _, item := range report.Servers {
		near := !strings.HasPrefix(item.Name, "far")
		if near && (item.RunsOn == "" || item.RunsOnAnswer != No || item.RunsOnKeyExchange != judgement.NoPQ || item.NotLinked != "") {
			t.Errorf("%s: %+v", item.Name, item)
		}
		if !near && (item.RunsOn != "" || item.NotLinked == "") {
			t.Errorf("%s: on %q, not linked because %q", item.Name, item.RunsOn, item.NotLinked)
		}
	}
	for _, machine := range report.Machines {
		if want := map[string]int{"box": 2}[machine.Name]; len(machine.Serves) != want {
			t.Errorf("%s serves %q, want %d", machine.Name, machine.Serves, want)
		}
	}
}

// TestProof: "Not used" is said of something with an overall answer and no
// certificate line, and not of a container image, which has neither.
func TestProof(t *testing.T) {
	item := Item{}
	if got := item.Proof(); got != "" {
		t.Errorf("an image: %q", got)
	}
	item.Summary.Status.State = judgement.Ready
	if got := item.Proof(); got != "Not used" {
		t.Errorf("no certificate line: %q", got)
	}
	item.Summary.Certificate.State = "Classical"
	if got := item.Proof(); got != "Classical" {
		t.Errorf("a certificate line: %q", got)
	}
}

func TestNoSoftware(t *testing.T) {
	if got := NoSoftware([]Item{{Answer: None}, {Answer: No}, {Answer: None}, {}}); got != 2 {
		t.Errorf("got %d, want 2", got)
	}
}

// TestImageReasons: an image that is not ready is explained by what is not, and
// a ready one by what makes it so.
func TestImageReasons(t *testing.T) {
	part := func(name, answer string) hostreport.PQPart {
		return hostreport.PQPart{Protocol: hostreport.AnswerTLS, What: name, PostQuantum: answer, Why: "tried", Path: "/lib/" + name}
	}
	image := func(name, answer string, parts ...hostreport.PQPart) hostreport.ImageReadiness {
		return hostreport.ImageReadiness{Name: name, Answers: hostreport.NewAnswers(hostreport.AnswerTLS, answer), Parts: parts}
	}
	good, bad := part("new.so", Yes), part("old.so", No)
	record := results.Record{Kind: results.KindHost, Host: &hostreport.Report{Machine: hostreport.Machine{HostName: "box"},
		PQReadiness: &hostreport.PQReadiness{Images: []hostreport.ImageReadiness{image("mixed", Partly, good, bad), image("ready", Yes, good)}}}}
	for _, item := range Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Images {
		want := map[string]string{"mixed": "old.so", "ready": "new.so"}[item.Name]
		if len(item.Reasons) != 1 || !strings.Contains(item.Reasons[0], want) {
			t.Errorf("%s: %q, want only %s", item.Name, item.Reasons, want)
		}
	}
}

// TestCertificateLine: who uses a certificate is said only if that is known.
func TestCertificateLine(t *testing.T) {
	part := hostreport.PQPart{What: "web.example", PostQuantum: No, Why: "RSA"}
	if got := certificateLine(nil, part); got != "web.example: no (RSA)" {
		t.Errorf("nobody: %q", got)
	}
	part.Programs = []string{"nginx"}
	if got := certificateLine(nil, part); got != "web.example: no (RSA) [named by nginx]" {
		t.Errorf("not known to run: %q", got)
	}
	running := &hostreport.RunningPrograms{Complete: true}
	for use, want := range map[string]string{hostreport.UseSetToStart: "[not running, but set to start]", hostreport.UseSwitchedOff: "[not running, and not set to start]"} {
		part.Use = use
		if got := certificateLine(running, part); got != "web.example: no (RSA) "+want {
			t.Errorf("%s: %q", use, got)
		}
	}
	if got := (&hostreport.RunningPrograms{}).IdleServer(hostreport.UseSetToStart); got != "not seen running, but set to start" {
		t.Errorf("not every program was seen: %q", got)
	}
}

// TestClientService: a client is called by the name its protocol gives it.
func TestClientService(t *testing.T) {
	item := clientItem(list.All(), &netreport.Client{Protocol: "odd"})
	if item.Service != "ODD" || item.Answer != Unknown || item.Reasons[0] != "nothing it offered could be read" {
		t.Errorf("nothing read: %+v", item)
	}
	item = clientItem(list.All(), &netreport.Client{Protocol: "ssh", SSH: &sshreport.ClientReport{ClientBanner: "SSH-2.0-PuTTY"}})
	if item.Service != "SSH PuTTY" {
		t.Errorf("an SSH client: %+v", item)
	}
}
