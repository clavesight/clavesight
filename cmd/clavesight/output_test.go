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
	args = append([]string{"-protocol", "tls", "-redirect-check", "off", "-quic-check", "off"}, extra...)
	return append(args, host, port), address
}

// A scan with no -save keeps its result in clavesight.jsonl in the current
// folder and prints a summary that says so, and how to read the report.
func TestScanSavesToTheDefaultFile(t *testing.T) {
	t.Chdir(t.TempDir())
	args, address := scanArgs(t)
	printed := runNet(t, args...)
	wantAll(t, "the summary", printed, "Harvest now, decrypt later:", "Certificate:", "Overall:",
		"Saved to clavesight.jsonl", "-target "+address+" -report text")
	if strings.Contains(printed, "CLAVESIGHT REPORT") || strings.Contains(printed, "TLS 1.3") {
		t.Errorf("a plain scan printed the full report:\n%s", printed)
	}
	data, err := os.ReadFile("clavesight.jsonl")
	if err != nil || !strings.Contains(string(data), `"record":"server"`) {
		t.Fatalf("clavesight.jsonl: %v, %s", err, data)
	}
	// The hint works: the named result is shown in full.
	wantAll(t, "the hint", runNet(t, "-from", "clavesight.jsonl", "-target", address), "TLS 1.3")
}

// -report prints the full report and still saves; -save none saves nothing.
func TestReportAndSaveNone(t *testing.T) {
	t.Chdir(t.TempDir())
	args, _ := scanArgs(t, "-report", "text")
	wantAll(t, "-report text", runNet(t, args...), "TLS 1.3")
	if _, err := os.Stat("clavesight.jsonl"); err != nil {
		t.Errorf("-report did not save: %v", err)
	}

	if err := os.Remove("clavesight.jsonl"); err != nil {
		t.Fatal(err)
	}
	args, _ = scanArgs(t, "-save", "none")
	wantAll(t, "-save none", runNet(t, args...), "Nothing was saved", "-report text")
	if _, err := os.Stat("clavesight.jsonl"); err == nil {
		t.Error("-save none still wrote clavesight.jsonl")
	}
}

// -save - writes the records to standard output, one line each, and the
// summary goes elsewhere.
func TestSaveToStandardOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	args, _ := scanArgs(t, "-save", "-")
	printed := runNet(t, args...)
	if lines := strings.Split(strings.TrimSpace(printed), "\n"); len(lines) != 1 || !strings.HasPrefix(lines[0], "{") {
		t.Errorf("want one JSON line, got:\n%s", printed)
	}
	if _, err := os.Stat("clavesight.jsonl"); err == nil {
		t.Error("-save - also wrote clavesight.jsonl")
	}
}

func TestRetiredAndConflictingFlags(t *testing.T) {
	for _, args := range [][]string{{"-format", "json"}, {"--format=json"}} {
		err := checkRetiredFlags(append(args, "example.com", "443"))
		if err == nil || !strings.Contains(err.Error(), "-report") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := checkRetiredFlags([]string{"-sni", "format.example", "example.com", "443"}); err != nil {
		t.Error(err)
	}
	if err := checkReportAndSave(true, destination{stdout: true}); err == nil {
		t.Error("-report with -save - was accepted")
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
	err := chooseDestination("", false).check()
	if err == nil || !strings.Contains(err.Error(), "-save PATH") || !strings.Contains(err.Error(), "-save none") {
		t.Errorf("got %v", err)
	}
	if err := chooseDestination("none", true).check(); err != nil {
		t.Error(err)
	}
}

// A machine's summary names it as the machine, as a server's names its service.
func TestHostSummaryNamesTheMachine(t *testing.T) {
	t.Chdir(t.TempDir())
	var status int
	printed := printedBy(t, func() { status = hostCommand([]string{"-search-path", t.TempDir()}) })
	if status != 0 {
		t.Fatalf("exit status %d", status)
	}
	wantAll(t, "the host summary", printed, " (this machine)\n", "Harvest now, decrypt later:")
}
