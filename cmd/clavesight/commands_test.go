package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/results"
)

// These tests run the commands from start to finish, as a user would, against
// a server on this machine. Command lines that are refused are in
// usage_test.go.

// printedBy runs a command and returns what it printed.
func printedBy(t *testing.T, command func()) string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	old := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = old }()
	command()
	written, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(written)
}

// runClavesight runs a command line that should succeed, and returns what it
// printed.
func runClavesight(t *testing.T, args ...string) string {
	t.Helper()
	return printedBy(t, func() {
		if code := run(args); code != 0 {
			t.Errorf("%q: exit code %d", args, code)
		}
	})
}

// wantAll checks that each piece of text is in what was printed.
func wantAll(t *testing.T, what, printed string, pieces ...string) {
	t.Helper()
	for _, piece := range pieces {
		if !strings.Contains(printed, piece) {
			t.Errorf("%s: %q is missing from:\n%.1500s", what, piece, printed)
		}
	}
}

// TestScanSaveAndReport scans a list of targets, saves the results, and then
// does with the file everything a results file is for.
func TestScanSaveAndReport(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	address := server.Listener.Addr().String()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	targets := filepath.Join(folder, "targets.txt")
	saved := filepath.Join(folder, "results.jsonl")
	line := host + " " + port + " protocol=tls redirect-check=off quic-check=off\n"
	// The same server twice, once under a site of its own: two results.
	if err := os.WriteFile(targets, []byte(line+strings.TrimSuffix(line, "\n")+" site=other\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	page := runClavesight(t, "scan", "--targets", targets, "--save", saved, "--format", "markdown")
	wantAll(t, "a list of targets", page, host, port)
	records, _, err := results.Read(saved)
	if err != nil || len(records) != 2 {
		t.Fatalf("%d records, error %v", len(records), err)
	}
	for _, record := range records {
		if record.RunTargets == nil || *record.RunTargets != 2 {
			t.Errorf("run_targets = %v, want 2", record.RunTargets)
		}
	}
	wantAll(t, "one target", runClavesight(t, "--protocol", "tls", "--redirect-check", "off", "--no-save", "--format", "json", host, port), `"TLS 1.3"`)

	for format, piece := range map[string]string{
		"text": host, "markdown": host, "html": "<html", "csv": "kind,answer,name", "json": "{", "cbom": "CycloneDX",
	} {
		wantAll(t, "report as "+format, runClavesight(t, "report", saved, "--format", format), piece)
	}
	wantAll(t, "--name", runClavesight(t, "report", saved, "--name", address), "TLS 1.3")

	// --full gives the overview and then the reports, in every format that
	// can hold them.
	if printed := runClavesight(t, "report", saved); strings.Contains(printed, "TLS 1.3") {
		t.Errorf("report without --full gave a full report:\n%s", printed)
	}
	for format, pieces := range map[string][]string{
		"text":     {"CLAVESIGHT READINESS REPORT", "CLAVESIGHT REPORT\n=", "TLS 1.3"},
		"markdown": {"# Clavesight readiness report", "\n# " + address, "TLS 1.3"},
		"html":     {"<html", `<a href="#part-1">`, `<h1 id="part-1">`, "TLS 1.3"},
		"json":     {`"record":"readiness"`, `"servers"`, `"key_exchange"`, `"pq_readiness"`, `"answer"`, "\n{\"record\":\"server\"", `"TLS 1.3"`},
		"cbom":     {"CycloneDX"},
	} {
		wantAll(t, "report --full as "+format, runClavesight(t, "report", saved, "--full", "--format", format), pieces...)
	}

	policyFile := filepath.Join(folder, "policy.json")
	written := runClavesight(t, "policy", "write")
	if !json.Valid([]byte(written)) {
		t.Fatal("policy write did not print JSON")
	}
	if err := os.WriteFile(policyFile, []byte(written), 0o600); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "policy check", runClavesight(t, "policy", "check", policyFile, saved), "rule")
}

// jsonLines decodes what a command printed as JSON Lines.
func jsonLines(t *testing.T, printed string) []map[string]any {
	t.Helper()
	documents := []map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(printed), "\n") {
		var document map[string]any
		if err := json.Unmarshal([]byte(line), &document); err != nil {
			t.Fatalf("not one document to a line: %v\n%.300s", err, line)
		}
		documents = append(documents, document)
	}
	return documents
}

// TestJSONReportIsTheRecord: a report as JSON is the saved record with
// "judged" added and nothing else changed, a target that failed is among
// them, and what was printed can itself be read as a results file.
func TestJSONReportIsTheRecord(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := closed.Addr().String()
	closed.Close()
	folder := t.TempDir()
	targets, saved, kept := filepath.Join(folder, "targets.txt"), filepath.Join(folder, "saved.jsonl"), filepath.Join(folder, "printed.jsonl")
	list := server.Listener.Addr().String() + " protocol=tls redirect-check=off quic-check=off\n" + refused + "\n"
	if err := os.WriteFile(targets, []byte(strings.ReplaceAll(list, "127.0.0.1:", "127.0.0.1 ")), 0o600); err != nil {
		t.Fatal(err)
	}
	printed := printedBy(t, func() {
		if code := run([]string{"scan", "--targets", targets, "--parallel", "1", "--save", saved, "--format", "json"}); code == 0 {
			t.Error("exit code 0, though a target failed")
		}
	})
	file, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	reports, records := jsonLines(t, printed), jsonLines(t, string(file))
	if len(reports) != 2 || len(records) != 2 {
		t.Fatalf("%d reports and %d records, want 2 of each", len(reports), len(records))
	}
	for i, report := range reports {
		_, judged := report["judged"]
		if want := report["record"] == "server"; judged != want {
			t.Errorf("a %v report has judged: %t, want %t", report["record"], judged, want)
		}
		if _, judged := records[i]["judged"]; judged {
			t.Error("the results file holds what was judged")
		}
		delete(report, "judged")
		if !reflect.DeepEqual(report, records[i]) {
			t.Errorf("printed:\n%v\nsaved:\n%v", report, records[i])
		}
	}

	if err := os.WriteFile(kept, []byte(printed), 0o600); err != nil {
		t.Fatal(err)
	}
	if read, warnings, err := results.Read(kept); err != nil || len(read) != 2 || len(warnings) != 0 {
		t.Errorf("read %d records from what was printed, warnings %q, error %v", len(read), warnings, err)
	}
}

// TestHostCommand runs "clavesight host" on this machine, searching only an
// empty folder, and saves the result.
func TestHostCommand(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "results.jsonl")
	var status int
	report := printedBy(t, func() {
		status = run([]string{"host", "--search-path", t.TempDir(), "--format", "json", "--save", saved})
	})
	if status != 0 || !json.Valid([]byte(report)) {
		t.Fatalf("exit status %d, printed %.500s", status, report)
	}
	// One result is given in full; the formats scripts read do not change.
	wantAll(t, "the saved result", runClavesight(t, "report", saved), "CLAVESIGHT HOST REPORT", "WHAT WAS SEARCHED")
	wantAll(t, "the saved result as csv", runClavesight(t, "report", saved, "--format", "csv"), "kind,answer,name")
}

// TestOnlyResult checks when report gives a result in full without being asked:
// the file holds that one and nothing else, and the format is one that people
// read.
func TestOnlyResult(t *testing.T) {
	server := results.Record{Kind: results.KindServer}
	one, two := []results.Record{server}, []results.Record{server, server}
	for _, c := range []struct {
		name           string
		servers, hosts []results.Record
		failed         []string
		format         string
		want           bool
	}{
		{"one server", one, nil, nil, formatText, true},
		{"one machine", nil, one, nil, formatHTML, true},
		{"Markdown", one, nil, nil, formatMarkdown, true},
		{"two servers", two, nil, nil, formatText, false},
		{"a server and a machine", one, one, nil, formatText, false},
		{"a failed scan too", one, nil, []string{"example.com port 443"}, formatText, false},
		{"nothing", nil, nil, nil, formatText, false},
		{"json", one, nil, nil, formatJSON, false},
		{"csv", one, nil, nil, formatCSV, false},
		{"cbom", one, nil, nil, formatCBOM, false},
	} {
		if _, only := onlyResult(c.servers, nil, c.hosts, c.failed, c.format); only != c.want {
			t.Errorf("%s: %v, want %v", c.name, only, c.want)
		}
	}
}
