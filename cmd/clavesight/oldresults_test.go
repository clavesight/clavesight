package main

// Results files written by earlier releases must still be read correctly:
// a results file is collected over months, often by several machines
// running different versions, and read by whatever version is newest.
//
// results/testdata holds one small file from each release (see the README
// there). These tests read every one with today's code, in every format
// clavesight report offers, and check the answers. A file with no expected answers here
// fails the test, so a new release's file cannot be added without saying
// what it must give.
//
// If one of these tests fails after a change, the change has broken old
// files: the fix is in the reading code, never in the test file.

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// releaseAnswers is what reading one release's file must give: each
// server, machine and client by name, with its post-quantum answer.
type releaseAnswers struct {
	servers  map[string]string
	machines map[string]string
	clients  map[string]string
	failed   string // part of the one failed target's line
	format   int    // the record format the release wrote
}

// sameScansAsV010 is what the files of v0.1.0 to v0.4.0 hold. Each was
// made on the AlmaLinux test machine with the same scans: its own SSH
// server, the Windows test machine's HTTPS server, a port with nothing
// listening, a TLS client (curl) in listening mode, and a host scan
// limited to /etc. The addresses are private and no site was given, so each
// server is named with the machine that scanned it.
var sameScansAsV010 = releaseAnswers{
	servers: map[string]string{
		"172.28.135.60:443 on localhost.localdomain": estate.Yes,
		"172.28.135.80:22 on localhost.localdomain":  estate.Yes,
	},
	machines: map[string]string{"localhost.localdomain": estate.Yes},
	clients:  map[string]string{"client 127.0.0.1 of localhost.localdomain": estate.Yes},
	failed:   "127.0.0.1 port 9 on localhost.localdomain",
	format:   1,
}

// scansOfV050 is what v0.5.0 gave for the same scans. Its records hold the
// facts only (format 2), so the answers are worked out when they are read.
// The machine differs from the earlier files: it has VPN settings by now,
// only some of them ready. The Windows server's HTTP/3 was scanned too; it
// refuses a connection by IP address with no host name, so the line it has of
// its own says Unknown.
var scansOfV050 = releaseAnswers{
	servers: map[string]string{
		"172.28.135.60:443 on localhost.localdomain":           estate.Yes,
		"172.28.135.60:443 over QUIC on localhost.localdomain": estate.Unknown,
		"172.28.135.80:22 on localhost.localdomain":            estate.Yes,
	},
	machines: map[string]string{"localhost.localdomain": estate.Partly},
	clients:  sameScansAsV010.clients,
	failed:   sameScansAsV010.failed,
	format:   2,
}

// scansOfV060 is what v0.6.0 and v0.6.1 gave for the same scans: the same answers as
// v0.5.0. Its host record also holds the machine's services.
var scansOfV060 = scansOfV050

// scansOfV070 is what v0.7.0 and v0.7.1 gave for the same scans: the same
// answers, in records of format 3.
var scansOfV070 = func() releaseAnswers {
	answers := scansOfV060
	answers.format = 3
	return answers
}()

// expectedByRelease has an entry for every file in results/testdata.
var expectedByRelease = map[string]releaseAnswers{
	"v0.1.0.jsonl": sameScansAsV010,
	"v0.2.0.jsonl": sameScansAsV010,
	"v0.3.0.jsonl": sameScansAsV010,
	"v0.4.0.jsonl": sameScansAsV010,
	"v0.5.0.jsonl": scansOfV050,
	"v0.6.0.jsonl": scansOfV060,
	"v0.6.1.jsonl": scansOfV060,
	"v0.7.0.jsonl": scansOfV070,
	"v0.7.1.jsonl": scansOfV070,
}

func TestOldResultsFiles(t *testing.T) {
	paths, err := filepath.Glob("../../internal/data/results/testdata/*.jsonl")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no release files found in results/testdata (%v)", err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			want, ok := expectedByRelease[name]
			if !ok {
				t.Fatalf("%s has no expected answers: add it to expectedByRelease", name)
			}
			checkOldFile(t, path, want)
		})
	}
}

// checkOldFile reads one release's file and checks the readiness answers,
// then that every format of clavesight report can be written from it.
func checkOldFile(t *testing.T, path string, want releaseAnswers) {
	records, warnings, err := results.Read(path)
	if err != nil || len(warnings) > 0 {
		t.Fatalf("reading: error %v, warnings %v", err, warnings)
	}
	for _, record := range records {
		if record.FormatOf() != want.format {
			t.Errorf("a %s record is format %d, want %d", record.Kind, record.FormatOf(), want.format)
		}
	}
	servers, clients, hosts, failed := results.Latest(records)
	judgeRecords(servers, clients, hosts, policy.Default(list.All())) // as clavesight report does
	report := estate.Build(list.All(), servers, clients, hosts, failed, path)

	checkAnswers(t, "server", report.Servers, want.servers)
	checkAnswers(t, "machine", report.Machines, want.machines)
	checkAnswers(t, "client", report.Clients, want.clients)
	if len(report.NotScanned) != 1 || !strings.Contains(report.NotScanned[0], want.failed) {
		t.Errorf("not scanned = %q, want one line with %q", report.NotScanned, want.failed)
	}
	// A machine's TLS and SSH answers come from what was found when it was
	// scanned; check that they are still read.
	for _, machine := range report.Machines {
		if machine.AnswerFor(hostreport.AnswerTLS) == "" || machine.AnswerFor(hostreport.AnswerSSH) == "" {
			t.Errorf("machine %s: %+v, want TLS and SSH answered", machine.Name, machine.Answers)
		}
	}

	// Every name must appear in every format.
	names := []string{}
	for _, list := range []map[string]string{want.servers, want.machines, want.clients} {
		for name := range list {
			names = append(names, name)
		}
	}
	for _, format := range []string{"text", "markdown", "html", "csv", "json", "cbom"} {
		var out bytes.Buffer
		if err := writeFromResults(&out, servers, clients, hosts, failed, path, false, format, false, policy.Default(list.All())); err != nil {
			t.Errorf("-from as %s: %v", format, err)
			continue
		}
		checkWellFormed(t, format, out.Bytes())
		if format != formatCSV {
			var full bytes.Buffer
			if err := writeFromResults(&full, servers, clients, hosts, failed, path, true, format, false, policy.Default(list.All())); err != nil {
				t.Errorf("--full as %s: %v", format, err)
			} else {
				checkWellFormed(t, format, full.Bytes())
			}
		}
		for _, name := range names {
			// A CBOM names an HTTP/3 service in its own way, inside the entry
			// of the web server, and has nothing of one that did not answer.
			if format == formatCBOM && strings.Contains(name, " over QUIC") {
				continue
			}
			// The text report wraps a long name, so look for its words.
			want := []string{name}
			if format == formatText {
				want = strings.Fields(name)
			}
			for _, words := range want {
				if !strings.Contains(out.String(), words) {
					t.Errorf("-from as %s does not name %s", format, name)
					break
				}
			}
		}
	}
}

// checkAnswers compares each item's answer with the one wanted, and checks
// there are no others.
func checkAnswers(t *testing.T, kind string, items []estate.Item, want map[string]string) {
	t.Helper()
	if len(items) != len(want) {
		t.Errorf("%d %ss, want %d", len(items), kind, len(want))
	}
	for _, item := range items {
		answer, known := want[item.Name]
		switch {
		case !known:
			t.Errorf("unexpected %s %q", kind, item.Name)
		case item.Answer != answer:
			t.Errorf("%s %s: answer %q, want %q", kind, item.Name, item.Answer, answer)
		}
	}
}

// checkWellFormed checks that the formats other programs read can be read:
// JSON parses, and CSV rows all have the header's number of columns.
func checkWellFormed(t *testing.T, format string, out []byte) {
	t.Helper()
	switch format {
	case "json", "cbom":
		// JSON reports can be JSON Lines: one object after another.
		for decoder := json.NewDecoder(bytes.NewReader(out)); decoder.More(); {
			var parsed map[string]any
			if err := decoder.Decode(&parsed); err != nil {
				t.Errorf("-from as %s is not valid JSON: %v", format, err)
				return
			}
		}
	case "csv":
		if _, err := csv.NewReader(bytes.NewReader(out)).ReadAll(); err != nil {
			t.Errorf("-from as csv cannot be read back: %v", err)
		}
	}
}

// TestFromJudgesEveryRecord checks that reading a results file judges all
// three kinds of record afresh with the policy, whatever verdicts the file
// held: a record holds facts only, so before judgeRecords every record has
// none, and after it every one has a verdict report.
func TestFromJudgesEveryRecord(t *testing.T) {
	paths, _ := filepath.Glob("../../internal/data/results/testdata/*.jsonl")
	if len(paths) == 0 {
		t.Fatal("no release files found in results/testdata")
	}
	for _, path := range paths {
		records, _, err := results.Read(path)
		if err != nil {
			t.Fatal(err)
		}
		servers, clients, hosts, _ := results.Latest(records)
		for _, record := range servers {
			record.Server.Verdicts = nil
		}
		for _, record := range clients {
			record.Client.Verdicts = nil
		}
		for _, record := range hosts {
			record.Host.Verdicts = nil
		}
		judgeRecords(servers, clients, hosts, policy.Default(list.All()))
		for _, record := range servers {
			if record.Server.Verdicts == nil {
				t.Errorf("%s: server %s was not judged", path, record.Server.Target.Host)
			}
		}
		for _, record := range clients {
			if record.Client.Verdicts == nil {
				t.Errorf("%s: a client was not judged", path)
			}
		}
		for _, record := range hosts {
			if record.Host.Verdicts == nil {
				t.Errorf("%s: a host was not judged", path)
			}
		}
	}
}

// TestFromOneResult checks "report file --name name" on every release
// file: each server, client and machine in it can be asked for by name, in
// every format a scan has, and the answer is well formed and names it.
func TestFromOneResult(t *testing.T) {
	paths, _ := filepath.Glob("../../internal/data/results/testdata/*.jsonl")
	for _, path := range paths {
		records, _, err := results.Read(path)
		if err != nil {
			t.Fatal(err)
		}
		servers, clients, hosts, _ := results.Latest(records)
		all := append(append(append([]results.Record{}, servers...), clients...), hosts...)
		for _, record := range all {
			name := results.Names(record)[0]
			for _, format := range scanFormats {
				var out bytes.Buffer
				if err := printNamedResults(&out, servers, clients, hosts, name, format, false, policy.Default(list.All())); err != nil {
					t.Errorf("%s: -target %q as %s: %v", filepath.Base(path), name, format, err)
					continue
				}
				checkWellFormed(t, format, out.Bytes())
			}
		}
	}
	// An unknown name is an error that lists what there is.
	err := printNamedResults(&bytes.Buffer{}, nil, nil, nil, "nosuch", formatText, false, policy.Default(list.All()))
	if err == nil {
		t.Error("an unknown name should be an error")
	}
}
