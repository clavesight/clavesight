package main

// A safety net for adding a protocol.
//
// Each protocol has its own field in netreport.Server (and, for listening
// mode, in netreport.Client), and several packages have a "which protocol is
// this?" list of their own. Forgetting one of those lists does not stop the
// program building: the report is just silently empty in one place.
//
// These tests fill in one protocol at a time and check that every report
// says something about it. A new field with no sample here fails the test
// too, so a new protocol cannot be left out by accident: give it a sample.

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/oraclereport"
	"github.com/clavesight/clavesight/internal/data/report/pptpreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// serverSample is a small server report holding one protocol only. marker
// is a text that comes from that protocol's part of the report, so seeing
// it in an output shows the output read that part.
type serverSample struct {
	field  string // the field of netreport.Server it fills in
	marker string
	fill   func(report *netreport.Server)
}

var serverSamples = []serverSample{
	{"TLS", "TLS 1.0", func(r *netreport.Server) {
		r.TLS = oldTLS()
	}},
	{"TLS", "TLS 1.0", func(r *netreport.Server) {
		r.StartTLS = netreport.StartTLSMSSQL // SQL Server's two reports have their own path
		r.TLS = oldTLS()
	}},
	{"MSSQLStrict", "TLS 1.0", func(r *netreport.Server) {
		r.StartTLS = netreport.StartTLSMSSQL // only SQL Server has a strict report
		r.MSSQLStrict = oldTLS()
	}},
	{"SSH", "diffie-hellman-group1-sha1", func(r *netreport.Server) {
		r.SSH = &sshreport.Report{KeyExchange: []sshreport.AlgorithmReport{oldSSHKeyExchange()}}
	}},
	{"IKE", "MODP-1024", func(r *netreport.Server) {
		r.IKE = &ikereport.Report{IKEv2Supported: true, KeyExchange: []ikereport.AlgorithmReport{oldIKEGroup()}}
	}},
	{"VNC", "VNC Authentication", func(r *netreport.Server) {
		r.VNC = &vncreport.Report{SecurityTypes: []vncreport.TypeReport{
			{ID: 2, Name: "VNC Authentication", Primitives: []string{"DES"}}}}
	}},
	{"VNC", "TLS 1.0", func(r *netreport.Server) {
		// VNC can carry TLS, reported beside the VNC part.
		r.VNC = &vncreport.Report{SecurityTypes: []vncreport.TypeReport{{ID: 19, Name: "VeNCrypt"}}}
		r.TLS = oldTLS()
	}},
	{"Oracle", "Oracle Net", func(r *netreport.Server) {
		r.Oracle = &oraclereport.Report{ListenerDetected: true, Primitives: oraclereport.NNEPrimitives}
	}},
	{"PPTP", "PPTP", func(r *netreport.Server) {
		r.PPTP = &pptpreport.Report{ServerDetected: true, Primitives: pptpreport.PPTPPrimitives}
	}},
}

// notProtocols are the fields of netreport.Server that hold something other
// than one protocol's results.
var notProtocols = map[string]bool{
	"HTTPS":        true, // one web request, not a protocol scan
	"RedirectScan": true, // a whole report of its own
	"QUICScan":     true, // a whole report of its own
	"Policy":       true,
	"Verdicts":     true, // the policy's judgement of the others
	"Coverage":     true, // how much the scan covered
}

func oldTLS() *tlsreport.Report {
	return &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{
		{Version: "TLS 1.0", Supported: true, Primitives: []string{"TLS 1.0"}}}}
}

func oldSSHKeyExchange() sshreport.AlgorithmReport {
	return sshreport.AlgorithmReport{Name: "diffie-hellman-group1-sha1", Primitives: []string{"FFDH-1024", "SHA-1"}}
}

func oldIKEGroup() ikereport.AlgorithmReport {
	return ikereport.AlgorithmReport{Name: "MODP-1024", ID: 2, Primitives: []string{"FFDH-1024"}}
}

// emptyServer is a server report with no protocol filled in.
func emptyServer() *netreport.Server {
	return &netreport.Server{
		Target:      netreport.Target{Host: "host.example", Port: 1, IPAddress: "192.0.2.1"},
		ScanStarted: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

// TestEveryServerProtocolHasASample fails when netreport.Server gains a field
// that serverSamples does not cover.
func TestEveryServerProtocolHasASample(t *testing.T) {
	sampled := map[string]bool{}
	for _, sample := range serverSamples {
		sampled[sample.field] = true
	}
	checkFieldsCovered(t, reflect.TypeOf(netreport.Server{}), sampled, notProtocols)
}

// checkFieldsCovered reports every part of a report (a field holding a
// pointer) that is neither sampled nor listed as not being a protocol.
func checkFieldsCovered(t *testing.T, report reflect.Type, sampled, others map[string]bool) {
	for i := 0; i < report.NumField(); i++ {
		field := report.Field(i)
		if field.Type.Kind() == reflect.Pointer && !sampled[field.Name] && !others[field.Name] {
			t.Errorf("%v.%s has no sample in this test: add one (see the top of the file)", report, field.Name)
		}
	}
}

// noSummary says whether an overview row has no answer about recorded
// traffic, as a protocol nothing draws would have. Its third cell is that
// answer; the certificate cell may well be unknown for a report with nothing
// else in it.
func noSummary(row string) bool {
	cells := strings.Split(row, "|")
	return len(cells) < 4 || strings.TrimSpace(cells[3]) == "❓ **unknown**"
}

func TestServerProtocolsReachEveryReport(t *testing.T) {
	for _, sample := range serverSamples {
		t.Run(sample.field+" "+sample.marker, func(t *testing.T) {
			report := emptyServer()
			sample.fill(report)

			// Text report.
			checkMarker(t, "text report", sample.marker, serverText(t, emptyServer()), serverText(t, report))

			// The overview table of a page with several servers: it has
			// its own list of protocols.
			if row := overviewRow(t, report); noSummary(row) {
				t.Errorf("overview table: no summary: %s", row)
			}

			// CBOM.
			checkMarker(t, "CBOM", sample.marker, asJSON(t, cbom.Build(list.All(), emptyServer())), asJSON(t, cbom.Build(list.All(), report)))

			// Judging it (as policy check does) gives it a verdict.
			judge.Server(policy.Default(list.All()), report)
			if !strings.Contains(asJSON(t, report.Verdicts), `classification":"`) {
				t.Error("judge.Server: nothing was judged")
			}

			// Readiness report.
			record := results.NewServerRecord(report, results.Origin{}, "")
			items := estate.Build(list.All(), []results.Record{record}, nil, nil, nil, "test").Servers
			if len(items) != 1 {
				t.Fatalf("readiness report: %d lines, want 1", len(items))
			}
			if items[0].Answer == estate.Unknown {
				t.Errorf("readiness report: no answer: %v", items[0].Reasons)
			}
		})
	}
}

// clientSample is serverSample for listening mode.
type clientSample struct {
	field  string // the field of netreport.Client it fills in
	marker string
	fill   func(report *netreport.Client)
}

var clientSamples = []clientSample{
	{"TLS", "TLS 1.0", func(r *netreport.Client) {
		r.TLS = &tlsreport.ClientReport{ProtocolVersions: oldTLS().ProtocolVersions}
	}},
	{"SSH", "diffie-hellman-group1-sha1", func(r *netreport.Client) {
		r.SSH = &sshreport.ClientReport{KeyExchange: []sshreport.AlgorithmReport{oldSSHKeyExchange()}}
	}},
	{"IKE", "MODP-1024", func(r *netreport.Client) {
		r.IKE = &ikereport.ClientReport{Version: "IKEv2", Proposals: []ikereport.ClientProposal{
			{Number: 1, KeyExchange: []ikereport.AlgorithmReport{oldIKEGroup()}}}}
	}},
}

func emptyClient() *netreport.Client {
	return &netreport.Client{
		Mode:        "client",
		Client:      netreport.ClientAddress{IPAddress: "192.0.2.2", Port: 1},
		ConnectedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func TestEveryClientProtocolHasASample(t *testing.T) {
	sampled := map[string]bool{}
	for _, sample := range clientSamples {
		sampled[sample.field] = true
	}
	checkFieldsCovered(t, reflect.TypeOf(netreport.Client{}), sampled, map[string]bool{"Policy": true, "Verdicts": true, "Coverage": true})
}

func TestClientProtocolsReachEveryReport(t *testing.T) {
	for _, sample := range clientSamples {
		t.Run(sample.field, func(t *testing.T) {
			report := emptyClient()
			sample.fill(report)

			checkMarker(t, "text report", sample.marker, clientText(t, emptyClient()), clientText(t, report))

			if row := clientOverviewRow(t, report); noSummary(row) {
				t.Errorf("overview table: no summary: %s", row)
			}

			bom := cbom.BuildClient(list.All(), report)
			checkMarker(t, "CBOM", sample.marker, asJSON(t, cbom.BuildClient(list.All(), emptyClient())), asJSON(t, bom))
			// The CBOM also says what kind of client it was.
			if !strings.Contains(asJSON(t, bom.Metadata), sample.field+" ") {
				t.Errorf("CBOM: the client is not described as a client of kind %s", sample.field)
			}

			report.Verdicts = policy.Default(list.All()).JudgeClient(report)
			if !strings.Contains(asJSON(t, report.Verdicts), `classification":"`) {
				t.Error("JudgeClient: nothing was judged")
			}

			record := results.NewClientRecord(report, results.Origin{}, "")
			items := estate.Build(list.All(), nil, []results.Record{record}, nil, nil, "test").Clients
			if len(items) != 1 {
				t.Fatalf("readiness report: %d lines, want 1", len(items))
			}
			if items[0].Answer == estate.Unknown {
				t.Errorf("readiness report: no answer: %v", items[0].Reasons)
			}
		})
	}
}

// checkMarker checks that marker is in the output for the sample and not in
// the output for an empty report (which would make the check worthless).
func checkMarker(t *testing.T, what, marker, empty, filled string) {
	if strings.Contains(empty, marker) {
		t.Fatalf("%s: %q is there with no protocol at all; choose another marker", what, marker)
	}
	if !strings.Contains(filled, marker) {
		t.Errorf("%s: does not mention %q", what, marker)
	}
}

func serverText(t *testing.T, report *netreport.Server) string {
	var out bytes.Buffer
	if err := output.WriteText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func clientText(t *testing.T, report *netreport.Client) string {
	var out bytes.Buffer
	if err := output.WriteClientText(list.All(), &out, report); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// overviewRow is a server's line in the overview table of a combined
// report.
func overviewRow(t *testing.T, report *netreport.Server) string {
	return combinedRow(t, output.Part{Server: report}, "host.example port 1")
}

func clientOverviewRow(t *testing.T, report *netreport.Client) string {
	return combinedRow(t, output.Part{Client: report}, "192.0.2.2 port 1")
}

// combinedRow finds the table line for name in a Markdown combined report.
func combinedRow(t *testing.T, part output.Part, name string) string {
	var out bytes.Buffer
	if err := output.WriteCombinedMarkdown(list.All(), &out, []output.Part{part}); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "|") && strings.Contains(line, name) {
			return line
		}
	}
	t.Fatalf("no overview line for %s in:\n%s", name, out.String())
	return ""
}

func asJSON(t *testing.T, value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
