package main

// The commands that work from a results file: what they say, and which of its
// results they take.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/results"
)

// siteResults makes a results file with two servers, a client and a machine
// on one network, and a server on another, and gives its path.
func siteResults(t *testing.T) string {
	t.Helper()
	records, _, err := results.Read("../../internal/data/results/testdata/v0.7.1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sites.jsonl")
	add := func(record results.Record, site string) {
		record.Site = site
		if err := results.Append(path, record); err != nil {
			t.Fatal(err)
		}
	}
	for _, record := range records {
		if record.Kind == results.KindServer || record.Kind == results.KindClient || record.Kind == results.KindHost {
			add(record, "london")
		}
	}
	for _, record := range records {
		if record.Kind == results.KindServer {
			other := *record.Server
			other.Target.Host, other.Target.Port = "paris.example", scalar.Port(443)
			other.QUICScan = nil
			record.Server = &other
			add(record, "paris")
			break
		}
	}
	return path
}

func TestReportOnOneSite(t *testing.T) {
	path := siteResults(t)
	o := runAll(t, "report", path)
	wantAll(t, "what the file holds", o.message, "newest results for 3 servers, 1 client and 1 host.")
	wantAll(t, "everything", o.out, "paris.example", "172.28.135.80")

	o = runAll(t, "report", path, "--site", "london")
	wantAll(t, "london", o.message, "(site london)", "newest results for 2 servers, 1 client and 1 host.")
	wantNone(t, "london", o.out, "paris.example")

	// The one result of a site is given in full.
	o = runAll(t, "report", path, "--site", "paris")
	wantAll(t, "paris", o.message, "It holds one result, so this is its full report.")
	wantAll(t, "paris", o.out, "CLAVESIGHT REPORT\n", "paris.example")

	if o = runAll(t, "report", path, "--site", "nowhere"); o.code != 1 || !strings.Contains(o.message, "has no results in it") {
		t.Errorf("no such site: %d, %q", o.code, o.message)
	}
}

// A name that fits several results gives them all: as one page or CBOM, or
// one after another.
func TestReportByNameOfSeveral(t *testing.T) {
	path := filepath.Join(t.TempDir(), "twice.jsonl")
	records, _, err := results.Read(siteResults(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"one", "two"} {
		for _, record := range records {
			if record.Kind == results.KindServer && record.Server.Target.Host == "paris.example" || record.Kind == results.KindHost {
				record.Site = site
				if err := results.Append(path, record); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	report := func(format string, extra ...string) outcome {
		return runAll(t, append([]string{"report", path, "--name", "paris.example", "--format", format}, extra...)...)
	}
	if o := report("text"); strings.Count(o.out, "CLAVESIGHT REPORT\n") != 2 || !strings.Contains(o.out, "\n\nCLAVESIGHT REPORT\n") {
		t.Errorf("text: %.300s", o.out)
	}
	if o := report("json"); strings.Count(o.out, "\n") != 2 || len(jsonLines(t, o.out)) != 2 {
		t.Errorf("json: %.300s", o.out)
	}
	if o := report("html"); strings.Count(o.out, "<!DOCTYPE html>") != 1 || strings.Count(o.out, `id="part-`) != 2 {
		t.Errorf("html: %.300s", o.out)
	}
	if o := report("markdown"); strings.Count(o.out, "\n# paris.example") != 2 {
		t.Errorf("markdown: %.300s", o.out)
	}
	if o := report("cbom"); strings.Count(o.out, `"bomFormat"`) != 1 || strings.Count(o.out, "\n") < 20 {
		t.Errorf("cbom: %.300s", o.out)
	}
	if o := report("cbom", "--compact"); strings.Count(o.out, "\n") != 1 {
		t.Errorf("cbom --compact: %.300s", o.out)
	}

	// Machines cannot share a page.
	machine := "localhost.localdomain"
	if o := runAll(t, "report", path, "--name", machine, "--format", "html"); o.code != 1 || !strings.Contains(o.message, "names 2 results, including a machine") {
		t.Errorf("machines: %d, %q", o.code, o.message)
	}
	if o := runAll(t, "report", path, "--name", machine); strings.Count(o.out, "CLAVESIGHT HOST REPORT\n") != 2 {
		t.Errorf("machines as text: %.300s", o.out)
	}
}

// The files a report is saved to on a screen are named for what they hold.
func TestReportFilesAreNamed(t *testing.T) {
	path := siteResults(t)
	t.Chdir(t.TempDir())
	atScreen(t, true)
	for _, c := range []struct{ args, want string }{
		{"", "readiness.html"},
		{"--site paris", "paris.example-443.html"},
		{"--name 172.28.135.80", "172.28.135.80.html"},
	} {
		o := runAll(t, append([]string{"report", path, "--format", "html"}, strings.Fields(c.args)...)...)
		if _, err := os.Stat(c.want); err != nil || o.out != "" {
			t.Errorf("%q: %v; %s", c.args, err, o.message)
		}
	}
	for _, c := range []struct {
		kind, want string
	}{{results.KindClient, "client 127.0.0.1"}, {results.KindHost, "localhost.localdomain"}} {
		records, _, err := results.Read(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if record.Kind == c.kind && recordName(record) != c.want {
				t.Errorf("%s: %q, want %q", c.kind, recordName(record), c.want)
			}
		}
	}
}

// Lines that cannot be read are warned of, and a file of nothing else says so.
func TestDamagedResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "damaged.jsonl")
	if err := os.WriteFile(path, []byte("{\"record\":\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"report", path}, {"policy", "check", "strict", path}} {
		if o := runAll(t, args...); o.code != 1 || !strings.Contains(o.message, "warning: ") || !strings.Contains(o.message, "see the warnings above") {
			t.Errorf("%v: %d, %q", args, o.code, o.message)
		}
	}
	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"report", empty}, {"policy", "check", "strict", empty}} {
		if o := runAll(t, args...); o.code != 1 || !strings.Contains(o.message, "has no results in it") {
			t.Errorf("%v: %d, %q", args, o.code, o.message)
		}
	}
}

func TestPolicyCommands(t *testing.T) {
	path := siteResults(t)
	standard, strict := runClavesight(t, "policy", "write"), runClavesight(t, "policy", "write", "strict")
	if standard != runClavesight(t, "policy", "write", "standard") || strict == standard || !strings.Contains(strict, "{") {
		t.Error("policy write does not give the policy named")
	}
	if help := runClavesight(t, "policy"); !strings.Contains(help, "check") {
		t.Errorf("policy alone should give its help: %s", help)
	}

	folder := t.TempDir()
	write := func(name, text string) string {
		file := filepath.Join(folder, name)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	// One rule that decides something in every scan here, and one that cannot.
	mine := write("mine.json", `{"format": 1, "name": "Mine", "version": "1", "extends": "standard", "primitives": {
		"X25519": {"classification": "compliant"}, "Frodo-9999": {"classification": "non-compliant", "reason": "made up"}}}`)
	o := runAll(t, "policy", "check", mine, path)
	if o.code != 0 {
		t.Fatalf("exit code %d: %s", o.code, o.message)
	}
	wantAll(t, "policy check", o.out, "mine.json, extending the built-in standard policy, checked against the newest results in "+path+" (3 servers, 1 client, 1 host).\n",
		"in the policy file decided nothing:\n", "Frodo-9999", "A rule decides nothing when")
	wantNone(t, "policy check", o.out, "  primitive X25519")
	o = runAll(t, "policy", "check", mine, path, "--site", "paris")
	wantAll(t, "policy check of a site", o.out, "(1 server, 0 clients, 0 hosts)")

	used := write("used.json", `{"format": 1, "name": "Used", "version": "1", "extends": "standard", "primitives": {"X25519": {"classification": "compliant"}}}`)
	o = runAll(t, "policy", "check", used, path)
	wantAll(t, "a policy in use", o.out, "Every rule in the policy file decided something.")
}

// Every command that writes a report judges it with the policy asked for.
func TestPolicyIsAppliedEverywhere(t *testing.T) {
	path := siteResults(t)
	madeUpScans(t)
	folder := t.TempDir()
	t.Chdir(folder)
	const reason = "refused by the made-up policy"
	mine := filepath.Join(folder, "mine.json")
	if err := os.WriteFile(mine, []byte(`{"format": 1, "name": "Mine", "version": "1", "extends": "standard", "primitives": {
		"X25519": {"classification": "non-compliant", "reason": "`+reason+`"}, "P-256": {"classification": "non-compliant", "reason": "`+reason+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"one server":        {"scan", "web.example", "443", "--full", "--no-save"},
		"a list":            {"scan", "--targets", listOf(t, "a.example 443", "b.example 443"), "--format", "json", "--no-save"},
		"a result by name":  {"report", path, "--name", "paris.example"},
		"a file of one":     {"report", path, "--site", "paris"},
		"every full report": {"report", path, "--full"},
	} {
		o := runAll(t, append(args, "--policy", mine)...)
		if o.code != 0 || !strings.Contains(o.out, reason) {
			t.Errorf("%s: exit code %d, %q is not in %.400q (%s)", name, o.code, reason, o.out, o.message)
		}
		// And not without it, so that the words come from the policy.
		wantNone(t, name, runAll(t, args...).out, reason)
	}
	if o := listenFor(t, "1", 1, "--full", "--no-save", "--policy", mine); !strings.Contains(o.out, reason) {
		t.Errorf("a client: %.400q (%s)", o.out, o.message)
	}
}
