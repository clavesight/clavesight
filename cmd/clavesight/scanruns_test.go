package main

// What a scan prints, saves and says for one server and for a list, in every
// format, with a made-up scan in place of a real one so that each case is
// quick and the same every time.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/scanner"
)

// madeUpScans replaces scanning for the rest of the test and gives the options
// each scan was made with, by host. Every server answers as one that was
// really scanned did, but for the hosts whose names start with "bad".
func madeUpScans(t *testing.T) map[string]scanner.Options {
	t.Helper()
	records, _, err := results.Read("../../internal/data/results/testdata/v0.7.1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(records, func(r results.Record) bool { return r.Server != nil && r.Server.QUICScan != nil })
	if at < 0 {
		t.Fatal("no saved scan of a server with HTTP/3")
	}
	saved, err := json.Marshal(records[at].Server)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	made := map[string]scanner.Options{}
	old := scan
	t.Cleanup(func() { scan = old })
	scan = func(options scanner.Options) (*netreport.Server, error) {
		mu.Lock()
		defer mu.Unlock()
		made[options.Host] = options
		if strings.HasPrefix(options.Host, "bad") {
			return nil, errors.New("made-up failure")
		}
		var report netreport.Server
		if err := json.Unmarshal(saved, &report); err != nil {
			return nil, err
		}
		report.Target.Host, report.QUICScan.Target.Host = options.Host, options.Host
		if strings.HasPrefix(options.Host, "plain") {
			report.QUICScan = nil
		}
		return &report, nil
	}
	return made
}

// outcome is what one run of the program gave.
type outcome struct {
	code         int
	out, message string // standard output and standard error
}

func runAll(t *testing.T, args ...string) outcome {
	t.Helper()
	var o outcome
	o.message = errorOutput(t, func() { o.out = printedBy(t, func() { o.code = run(args) }) })
	return o
}

// listOf writes a list of targets and gives its path.
func listOf(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func wantNone(t *testing.T, what, printed string, pieces ...string) {
	t.Helper()
	for _, piece := range pieces {
		if strings.Contains(printed, piece) {
			t.Errorf("%s: %q should not be in:\n%.1500s", what, piece, printed)
		}
	}
}

func TestOneServer(t *testing.T) {
	madeUpScans(t)
	t.Chdir(t.TempDir())
	o := runAll(t, "web.example", "443", "--site", "R&D")
	if o.code != 0 || o.message != "" {
		t.Errorf("exit code %d, message %q", o.code, o.message)
	}
	// The summary in full, for the web server and its HTTP/3 service.
	wantAll(t, "the summary", o.out, "web.example port 443 (HTTPS (TLS)", "  Key exchange:  ", "  Certificate:  ", "  PQ readiness:  ",
		"To read the full report:\n", ` report --site "R&D" --name web.example:443`+"\n")
	if strings.Count(o.out, "  Key exchange:") != 2 {
		t.Errorf("want the HTTP/3 service too:\n%s", o.out)
	}

	o = runAll(t, "web.example", "443", "--full")
	wantAll(t, "the notes of a full report", o.message, "Saved to clavesight.jsonl. To read the full report:")
	wantNone(t, "the report", o.out, "Saved to")

	// With one server in it, a list says no more than a scan of one.
	o = runAll(t, "scan", "--targets", listOf(t, "plain.example 443"), "--no-save")
	wantAll(t, "a list of one", o.out, "  Key exchange:")
	wantAll(t, "a list of one", o.message, "Scanning 1 target, 4 at a time...")
	wantNone(t, "a list of one", o.message, "Finished:")

	o = runAll(t, "bad.example", "443")
	if o.code != 1 {
		t.Errorf("a failed scan: exit code %d", o.code)
	}
	wantAll(t, "a failed scan", o.message, "error: bad.example port 443: made-up failure\n")
}

// JSON is indented unless --compact asks for one line; a list is always a
// line for each, whatever its length.
func TestScanAsJSON(t *testing.T) {
	madeUpScans(t)
	t.Chdir(t.TempDir())
	lines := func(args ...string) int {
		t.Helper()
		return strings.Count(runAll(t, append(args, "--no-save")...).out, "\n")
	}
	for _, format := range []string{formatJSON, formatCBOM} {
		if n := lines("web.example", "443", "--format", format); n < 20 {
			t.Errorf("%s: %d lines, want it indented", format, n)
		}
		if n := lines("web.example", "443", "--format", format, "--compact"); n != 1 {
			t.Errorf("%s --compact: %d lines", format, n)
		}
	}
	if n := lines("scan", "--targets", listOf(t, "web.example 443"), "--format", "json"); n != 1 {
		t.Errorf("a list of one: %d lines", n)
	}
	if n := lines("scan", "--targets", listOf(t, "web.example 443", "bad.example 443"), "--format", "json"); n != 2 {
		t.Errorf("a list of two: %d lines", n)
	}
	o := runAll(t, "scan", "--targets", listOf(t, "a.example 443", "b.example 443"), "--format", "cbom", "--no-save")
	if strings.Contains(o.out, "\n\n") || strings.Count(o.out, `"bomFormat"`) != 2 {
		t.Errorf("two CBOMs: %.300s", o.out)
	}
}

func TestListOfServers(t *testing.T) {
	made := madeUpScans(t)
	t.Chdir(t.TempDir())
	list := listOf(t, "web.example 443", "bad.example 8443 site=paris", "plain.example 443 site=rome timeout=9s sni=x.example protocol=tls redirect-check=off quic-check=off")
	o := runAll(t, "scan", "--targets", list, "--parallel", "1", "--site", "london", "--save", "all.jsonl")
	if o.code != 1 {
		t.Errorf("exit code %d, though one failed", o.code)
	}
	wantAll(t, "the notes", o.message, "Scanning 3 targets, 1 at a time...", "error: bad.example port 8443: made-up failure", "Finished: 2 scanned, 1 failed.")
	wantAll(t, "a line for each", o.out, "web.example port 443 (HTTPS (TLS)", ": key exchange: ", "; PQ readiness: ", "plain.example port 443",
		"Saved to all.jsonl. To compare them:\n", " report all.jsonl --site london\n")
	if n := strings.Count(o.out, "key exchange: "); n != 3 { // one for HTTP/3
		t.Errorf("%d lines, want 3:\n%s", n, o.out)
	}

	// Each line's settings are its own, and the rest have the command's.
	if got := made["plain.example"]; got.Timeout != 9*time.Second || got.ServerName != "x.example" || got.Protocol != "tls" ||
		got.RedirectCheck != "off" || got.QUICCheck != "off" {
		t.Errorf("the line's settings: %+v", got)
	}
	if got := made["web.example"]; got.Timeout != 5*time.Second || got.ServerName != "" || got.Protocol != "auto" ||
		got.RedirectCheck != "auto" || got.QUICCheck != "on" || got.OpenVPNKey != nil {
		t.Errorf("the usual settings: %+v", got)
	}
	records, _, err := results.Read("all.jsonl")
	if err != nil || len(records) != 3 {
		t.Fatalf("%d records, %v", len(records), err)
	}
	for i, site := range []string{"london", "paris", "rome"} {
		if records[i].Site != site || records[i].RunTargets == nil || *records[i].RunTargets != 3 {
			t.Errorf("record %d: site %q, targets %v", i, records[i].Site, records[i].RunTargets)
		}
	}
}

// Several servers make one page as HTML or Markdown, in the list's order, with
// those that failed; as text they come one after another.
func TestListOnOnePage(t *testing.T) {
	madeUpScans(t)
	t.Chdir(t.TempDir())
	list := listOf(t, "web.example 443", "bad.example 443", "plain.example 443")
	for format, start := range map[string]string{formatHTML: "<!DOCTYPE html>", formatMarkdown: "# "} {
		o := runAll(t, "scan", "--targets", list, "--no-save", "--parallel", "1", "--format", format)
		if strings.Count(o.out, start) == 0 || format == formatHTML && strings.Count(o.out, start) != 1 {
			t.Errorf("%s: not one page: %.200s", format, o.out)
		}
		first, last := strings.Index(o.out, "web.example"), strings.Index(o.out, "plain.example")
		if first < 0 || last < first {
			t.Errorf("%s: places %d and %d", format, first, last)
		}
		wantAll(t, format, o.out, "bad.example", "made-up failure")
		wantAll(t, format, o.message, "Scanned web.example port 443 (1 of 3).", "Scanned plain.example port 443 (3 of 3).")
	}
	o := runAll(t, "scan", "--targets", list, "--no-save", "--parallel", "1", "--full")
	if strings.HasPrefix(o.out, "\n") || !strings.Contains(o.out, "\n\nCLAVESIGHT REPORT\n") {
		t.Errorf("text reports should have an empty line between them, and none first: %.200q", o.out)
	}
	wantNone(t, "text", o.message, "Scanned ")

	// On a screen, the page is a file named for what it holds.
	atScreen(t, true)
	o = runAll(t, "scan", "--targets", list, "--no-save", "--format", "html")
	if _, err := os.Stat("servers.html"); err != nil || o.out != "" {
		t.Errorf("%v, printed %.100q", err, o.out)
	}
	wantAll(t, "the page's place", o.message, "Saved the report to servers.html.")
}

// A results file that stops taking results part-way is said for each, and the
// scan ends as a failure.
func TestResultsThatCannotBeSaved(t *testing.T) {
	madeUpScans(t)
	t.Chdir(t.TempDir())
	inner := scan
	scan = func(options scanner.Options) (*netreport.Server, error) {
		// Found writable before the scan, and a folder by its end.
		_ = os.Remove("all.jsonl")
		_ = os.Mkdir("all.jsonl", 0o700)
		return inner(options)
	}
	o := runAll(t, "web.example", "443", "--save", "all.jsonl")
	if o.code != 1 || !strings.Contains(o.message, "error: could not save to all.jsonl: ") {
		t.Errorf("exit code %d, message %q", o.code, o.message)
	}
}

// A page that cannot be made into a file is written out instead: the scan may
// have taken minutes.
func TestReportThatCannotBeAFile(t *testing.T) {
	t.Chdir(t.TempDir())
	atScreen(t, true)
	folder, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(folder); err != nil {
		t.Skip("the current folder cannot be removed here")
	}
	message := errorOutput(t, func() {
		if printed := write(t, formatHTML, "web01", "the page"); printed != "the page" {
			t.Errorf("printed %q", printed)
		}
	})
	if strings.Count(message, "so it is written here") != 1 {
		t.Errorf("message %q", message)
	}
}

func TestReadListFromStandardInput(t *testing.T) {
	path := listOf(t, "web.example 443", "[2001:db8::1] 0443")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	old := os.Stdin
	defer func() { os.Stdin = old }()
	os.Stdin = file
	targets, err := readTargets("-")
	if err != nil || len(targets) != 2 || targets[1].Host != "2001:db8::1" || targets[1].Port != "443" {
		t.Errorf("got %+v, %v", targets, err)
	}
}

// The words of --warning reach the reports.
func TestWarningOption(t *testing.T) {
	madeUpScans(t)
	t.Chdir(t.TempDir())
	t.Cleanup(func() { output.SetWarning(output.WarningRandom) })
	const usual = "Share with care."
	for words, want := range map[string]string{"FIXED": usual, "random": usual, "off": "", "For the network team only.": "For the network team only."} {
		o := runAll(t, "web.example", "443", "--no-save", "--warning", words)
		if want != "" {
			wantAll(t, words, o.out, want)
		}
		if want != usual {
			wantNone(t, words, o.out, usual)
		}
	}
}

func TestLookingForTheCommand(t *testing.T) {
	folder := t.TempDir()
	t.Chdir(folder)
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Args
	defer func() { os.Args = old }()
	for given, want := range map[string]string{
		"": "clavesight", "clavesight": "clavesight", filepath.Join(here, "cs"): "." + string(filepath.Separator) + "cs",
		filepath.Join(here, "bin", "cs"): quoted(filepath.Join(here, "bin", "cs")),
	} {
		os.Args = []string{given}
		if got := command(); got != want {
			t.Errorf("%q: %q, want %q", given, got, want)
		}
	}
}
