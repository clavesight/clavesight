package main

import (
	"encoding/json"
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/results"
)

// These tests run the commands from start to finish, as a user would, against
// a server on this machine. Only runs that succeed can be run this way: a
// mistake on the command line stops the program.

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

// runNet runs "clavesight net" with these arguments.
func runNet(t *testing.T, args ...string) string {
	t.Helper()
	// The flags are declared afresh each run.
	old := flag.CommandLine
	defer func() { flag.CommandLine = old }()
	flag.CommandLine = flag.NewFlagSet("clavesight", flag.ExitOnError)
	return printedBy(t, func() { netCommand(args) })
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
	if err := os.WriteFile(targets, []byte(line+line), 0o600); err != nil {
		t.Fatal(err)
	}

	page := runNet(t, "-targets", targets, "-save", saved, "-report", "markdown")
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
	wantAll(t, "one target", runNet(t, "-protocol", "tls", "-redirect-check", "off", "-save", "none", "-report", "json", host, port), `"TLS 1.3"`)

	for format, piece := range map[string]string{
		"text": host, "markdown": host, "html": "<html", "csv": "kind,answer,name", "json": "{", "cbom": "CycloneDX",
	} {
		wantAll(t, "-from as "+format, runNet(t, "-from", saved, "-report", format), piece)
	}
	wantAll(t, "-target", runNet(t, "-from", saved, "-target", address), "TLS 1.3")

	policyFile := filepath.Join(folder, "policy.json")
	written := runNet(t, "-write-policy")
	if !json.Valid([]byte(written)) {
		t.Fatal("-write-policy did not print JSON")
	}
	if err := os.WriteFile(policyFile, []byte(written), 0o600); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "-check-policy", runNet(t, "-policy", policyFile, "-check-policy", saved), "rule")
}

// TestHostCommand runs "clavesight host" on this machine, searching only an
// empty folder, and saves the result.
func TestHostCommand(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "results.jsonl")
	var status int
	report := printedBy(t, func() {
		status = hostCommand([]string{"-search-path", t.TempDir(), "-report", "json", "-save", saved})
	})
	if status != 0 || !json.Valid([]byte(report)) {
		t.Fatalf("exit status %d, printed %.500s", status, report)
	}
	wantAll(t, "the saved result", runNet(t, "-from", saved), "MACHINES")
}
