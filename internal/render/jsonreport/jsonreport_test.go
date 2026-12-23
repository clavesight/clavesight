package jsonreport

import (
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// verdictsOf are verdicts of a policy with this name.
func verdictsOf(name string) *judgement.Verdicts {
	return &judgement.Verdicts{Policy: &policyinfo.Info{Name: name}, Subjects: map[string]*judgement.Report{name: {}}}
}

// checkJudged fails the test unless a judgement has the verdicts of verdictsOf(name).
func checkJudged(t *testing.T, what string, j *Judged, name string) {
	t.Helper()
	switch {
	case j == nil:
		t.Errorf("%s: not judged", what)
	case j.Policy == nil || j.Policy.Name != name || j.Verdicts[name] == nil:
		t.Errorf("%s: policy %+v, verdicts %v; want those of %s", what, j.Policy, j.Verdicts, name)
	case j.ClavesightVersion == "":
		t.Errorf("%s: no version", what)
	}
}

// TestServer: a server's report has its own verdicts, and those of the scans
// inside it apart. The record is given today's format number, whatever it was
// read as.
func TestServer(t *testing.T) {
	scan := func(name string) *netreport.Server {
		return &netreport.Server{Service: "TLS", TLS: &tlsreport.Report{}, Verdicts: verdictsOf(name)}
	}
	server := scan("outer")
	server.RedirectScan, server.QUICScan = scan("redirect"), scan("quic")
	document := New(list.All(), results.Record{Kind: results.KindServer, Format: 1, Server: server})

	if document.Format != results.CurrentFormat {
		t.Errorf("format %d, want %d", document.Format, results.CurrentFormat)
	}
	checkJudged(t, "server", document.Judged, "outer")
	checkJudged(t, "redirect", document.Judged.RedirectScan, "redirect")
	checkJudged(t, "QUIC", document.Judged.QUICScan, "quic")
	if document.Judged.QUICScan.QUICScan != nil {
		t.Error("a scan that was not made is judged")
	}
}

// TestClientAndHost: the same for the other two kinds of record.
func TestClientAndHost(t *testing.T) {
	client := New(list.All(), results.Record{Kind: results.KindClient,
		Client: &netreport.Client{TLS: &tlsreport.ClientReport{}, Verdicts: verdictsOf("client")}})
	checkJudged(t, "client", client.Judged, "client")

	readiness := &hostreport.PQReadiness{}
	v := verdictsOf("host")
	host := New(list.All(), results.Record{Kind: results.KindHost, Host: &hostreport.Report{PQReadiness: readiness,
		Verdicts: &judgement.Report{Policy: v.Policy, Subjects: v.Subjects}}})
	checkJudged(t, "host", host.Judged, "host")
	if host.Judged.Readiness != readiness {
		t.Error("the readiness is missing")
	}
}

// TestNotJudged: a report no policy has judged still has a list of verdicts,
// though an empty one, and says there was no policy.
func TestNotJudged(t *testing.T) {
	for name, verdicts := range map[string]*judgement.Verdicts{"none": nil, "a policy without subjects": {Policy: &policyinfo.Info{Name: "p"}}} {
		document := New(list.All(), results.Record{Kind: results.KindServer, Server: &netreport.Server{Verdicts: verdicts}})
		if document.Judged == nil || document.Judged.Verdicts == nil || len(document.Judged.Verdicts) != 0 ||
			(document.Judged.Policy != nil) != (verdicts != nil) {
			t.Errorf("%s: %+v", name, document.Judged)
		}
	}
	if document := New(list.All(), results.Record{Kind: results.KindHost, Host: &hostreport.Report{}}); document.Judged.Policy != nil {
		t.Errorf("host: %+v", document.Judged)
	}
	if document := New(list.All(), results.Record{Kind: results.KindError}); document.Judged != nil {
		t.Errorf("a target that could not be scanned is judged: %+v", document.Judged)
	}
}

// TestWrite: one report is indented, one of several is a line, and lists with
// nothing in them are written as empty lists, never as null.
func TestWrite(t *testing.T) {
	overview := Overview(&estate.Report{Made: time.Date(2026, 12, 23, 9, 0, 0, 5, time.FixedZone("", 3600))})
	for compact, lines := range map[bool]int{true: 1, false: 5} {
		var out strings.Builder
		if err := Write(&out, overview, compact); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if n := strings.Count(text, "\n"); compact && n != lines || !compact && n < lines {
			t.Errorf("compact %v: %d lines", compact, n)
		}
		if !compact && !strings.HasPrefix(text, "{\n  \"") {
			t.Errorf("not indented by two spaces: %.20q", text)
		}
		if !strings.Contains(text, "2026-12-23T08:00:00Z") || !strings.Contains(text, "[]") {
			t.Errorf("compact %v: %s", compact, text)
		}
		// Only the number of targets is null: nobody knows it here.
		if n := strings.Count(text, "null"); n != 1 || !strings.Contains(text, `"run_targets":`) {
			t.Errorf("compact %v: %d nulls: %s", compact, n, text)
		}
	}
}
