package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scanArgs are the arguments that scan a local TLS server quickly.
func scanArgs(t *testing.T, extra ...string) (args []string, address string) {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	address = server.Listener.Addr().String()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	args = append([]string{"--protocol", "tls", "--redirect-check", "off", "--quic-check", "off"}, extra...)
	return append(args, host, port), address
}

// A scan with no --save keeps its result in clavesight.jsonl in the current
// folder and prints a summary that says so, and how to read the report.
func TestScanSavesToTheDefaultFile(t *testing.T) {
	t.Chdir(t.TempDir())
	args, address := scanArgs(t)
	printed := runClavesight(t, args...)
	wantAll(t, "the summary", printed, "Harvest now, decrypt later:", "Certificate:", "Overall:",
		"Saved to clavesight.jsonl", " report --name "+address+"\n", " report --name "+address+" --format html")
	if strings.Contains(printed, "CLAVESIGHT REPORT") || strings.Contains(printed, "TLS 1.3") {
		t.Errorf("a plain scan printed the full report:\n%s", printed)
	}
	data, err := os.ReadFile("clavesight.jsonl")
	if err != nil || !strings.Contains(string(data), `"record":"server"`) {
		t.Fatalf("clavesight.jsonl: %v, %s", err, data)
	}
	// The hint works: the named result is shown in full.
	wantAll(t, "the hint", runClavesight(t, "report", "--name", address), "TLS 1.3")
}

// --full prints the full report and still saves, as does a format other than
// text; "--format text" alone changes nothing. --no-save saves nothing.
func TestReportAndNoSave(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, full := range [][]string{{"--full"}, {"--full", "--format", "text"}, {"--format", "markdown"}} {
		args, _ := scanArgs(t, full...)
		wantAll(t, strings.Join(full, " "), runClavesight(t, args...), "TLS 1.3")
	}
	if _, err := os.Stat("clavesight.jsonl"); err != nil {
		t.Errorf("--full did not save: %v", err)
	}
	args, _ := scanArgs(t, "--format", "text")
	if printed := runClavesight(t, args...); strings.Contains(printed, "TLS 1.3") || !strings.Contains(printed, "To read the full report") {
		t.Errorf("--format text alone should print the summary:\n%s", printed)
	}

	if err := os.Remove("clavesight.jsonl"); err != nil {
		t.Fatal(err)
	}
	args, _ = scanArgs(t, "--no-save")
	wantAll(t, "--no-save", runClavesight(t, args...), "Nothing was saved", "scan again with --full")
	if _, err := os.Stat("clavesight.jsonl"); err == nil {
		t.Error("--no-save still wrote clavesight.jsonl")
	}
}

// --save - writes the records to standard output, one line each, and the
// summary goes elsewhere.
func TestSaveToStandardOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	args, _ := scanArgs(t, "--save", "-")
	printed := runClavesight(t, args...)
	if lines := strings.Split(strings.TrimSpace(printed), "\n"); len(lines) != 1 || !strings.HasPrefix(lines[0], "{") {
		t.Errorf("want one JSON line, got:\n%s", printed)
	}
	if _, err := os.Stat("clavesight.jsonl"); err == nil {
		t.Error("--save - also wrote clavesight.jsonl")
	}
}

// A results file that cannot be written is found before the scan, and the
// message offers the two ways out.
func TestUnwritableDefaultFile(t *testing.T) {
	folder := t.TempDir()
	if err := os.Mkdir(filepath.Join(folder, defaultSaveFile), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(folder)
	defaults := saveOptions{path: defaultSaveFile}
	_, err := defaults.destination(false, false)
	if err == nil || !strings.Contains(err.Error(), "--save FILE") || !strings.Contains(err.Error(), "--no-save") {
		t.Errorf("got %v", err)
	}
	nothing := saveOptions{path: defaultSaveFile, nothing: true}
	if _, err := nothing.destination(false, false); err != nil {
		t.Error(err)
	}
}

// A machine's summary names it as the machine, as a server's names its service.
func TestHostSummaryNamesTheMachine(t *testing.T) {
	t.Chdir(t.TempDir())
	var status int
	printed := printedBy(t, func() { status = run([]string{"host", "--search-path", t.TempDir()}) })
	if status != 0 {
		t.Fatalf("exit status %d", status)
	}
	wantAll(t, "the host summary", printed, " (this machine)\n", "Harvest now, decrypt later:")
}
