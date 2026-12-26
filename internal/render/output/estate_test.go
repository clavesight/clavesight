package output

// Tests of the readiness report with one of everything in it, in each format.

import (
	"encoding/csv"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

func summaryOf(keyExchange, reason, certificate, overall string) judgement.Summary {
	return judgement.Summary{KeyExchange: judgement.Line{State: keyExchange, Reason: reason}, Certificate: judgement.Line{State: certificate}, Status: judgement.Line{State: overall}}
}

// fullEstate is readinessReport with clients, images, sites, a machine with
// nothing found on it and one with everything, and an answer of a check
// added later.
func fullEstate() *estate.Report {
	report := readinessReport()
	report.Answers = []subject.MachineAnswer{{Protocol: hostreport.AnswerVPN, Label: "VPN"}, {Protocol: hostreport.AnswerDisk, Label: "Data at rest"}, {Protocol: "later", Label: "Later check"}}
	report.Servers[0].Site, report.Servers[1].Site = "paris", "london"
	report.Servers[1].NotLinked = "no machine has its address"
	report.Machines[0].Site = "paris"
	report.Machines[0].TPM = "TPM 2.0 (Intel)"
	report.Machines[0].Answers = hostreport.NewAnswers(hostreport.AnswerTLS, estate.No, hostreport.AnswerSSH, estate.Yes, hostreport.AnswerVPN, estate.Partly,
		hostreport.AnswerDisk, estate.Unknown, hostreport.AnswerCertificate, estate.No, "later", estate.Yes)
	report.Machines = append(report.Machines, estate.Item{Name: "bare", Answer: estate.None, Summary: summaryOf("Unknown", "", "None found", "Unknown")})
	report.Clients = []estate.Item{{Name: "client 192.0.2.7", Site: "london", Service: "TLS", Answer: estate.Yes, Checked: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		Summary: summaryOf("PQ only", "X25519MLKEM768", "Classical", "Ready"), RunsOn: "box", RunsOnAnswer: estate.Partly, RunsOnKeyExchange: "PQ in some software"}}
	report.Images = []estate.Item{{Name: "web:1", Service: "on box", Answer: estate.No, Summary: summaryOf("No PQ", "", "", ""), Reasons: []string{"TLS: OpenSSL 1.1.1", "SSH: old"}}}
	return report
}

func TestReadinessTextOfEverything(t *testing.T) {
	text := written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, fullEstate()) })
	wantInOrder(t, text,
		"\n\nMachines with no TLS or SSH software found: 1.\n",
		"KEY EXCHANGE  NO PQ  ENCRYPTION OPTIONAL", "\nServers       1 ", "\nClients       0 ",
		"KEY EXCHANGE  NO PQ  PQ IN SOME SOFTWARE", "\nMachines      0      1                    1        0                   2\n"+
			"Images        1      0                    0        0                   1\n\nPQ READINESS",
		"SERVERS\n-------", "not known: no machine has its address\n",
		"MACHINES\n--------", "  box (Debian 13)\n",
		"    Key exchange:               PQ in some software\n    Certificates and SSH keys:  Classical\n    PQ readiness:               Key exchange not ready\n    TLS:                        not ready\n    SSH:                        ready\n"+
			"    VPN:                        partly\n    Data at rest:               unknown\n    Later check:                ready\n    TPM:                        2.0 (Intel)\n    Serves:                     old.example:443\n    Why:\n",
		"  bare\n    Key exchange:               Unknown\n    Certificates and SSH keys:  None found\n    PQ readiness:               Unknown\n\nCONTAINER IMAGES\n----------------",
		"web:1  box      No PQ         TLS: OpenSSL 1.1.1; SSH: old\n",
		"CLIENTS\n-------", "client 192.0.2.7  TLS       PQ only       Classical              Ready         X25519MLKEM768  box (PQ in some software)\n",
		"NOT SCANNED\n-----------")
	wantNone(t, text, "(none found)", notTrustedLabel)

	// Without images they are not counted, and a machine with software is not
	// one without.
	text = written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, readinessReport()) })
	wantNone(t, text, "Images", "Machines with no TLS")
}

func TestReadinessTextOfNothing(t *testing.T) {
	text := written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, &estate.Report{}) })
	wantInOrder(t, text, "SERVERS\n-------\n", "  (none found)\n  No server scans in the results file.\n",
		"MACHINES\n--------\n", "  (none found)\n  Run \"clavesight host\"")
	doc := &document{}
	readinessTable(doc, [][]string{{"NAME"}}, "")
	if doc.String() != "  (none found)\n" {
		t.Errorf("a table with nothing to add says %q", doc.String())
	}
}

// What the policy file does not trust is a row in text, and a line of its own
// on the page.
func TestReadinessNotTrusted(t *testing.T) {
	report := readinessReport()
	report.Trust = judgement.NewTrust([]policyinfo.Untrusted{{Name: "lattice", Reason: "weakened in January"}})
	text := written(t, func(out *strings.Builder) error { return WriteReadinessText(list.All(), out, report) })
	wantInOrder(t, text, "Policy:", "Not trusted:   lattice (", "), by the policy file: weakened in January\n")
	page := written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, report) })
	wantInOrder(t, page, `<p class="meta">results.jsonl · made 2026-12-12 08:30:00 UTC</p>`, `<p class="policy"><strong>Policy:</strong> (none)</p>`, `<p class="not-trusted"><strong>Not trusted:</strong> lattice (`)
}

func readCSV(t *testing.T, report *estate.Report) []map[string]string {
	t.Helper()
	text := written(t, func(out *strings.Builder) error { return WriteReadinessCSV(out, report) })
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\uFEFF"))).ReadAll() // strict: every row as long as the first
	if err != nil {
		t.Fatal(err)
	}
	named := []map[string]string{}
	for _, row := range rows[1:] {
		cells := map[string]string{}
		for i, name := range rows[0] {
			if row[i] != "" {
				cells[name] = row[i]
			}
		}
		named = append(named, cells)
	}
	return named
}

func TestReadinessCSVOfEverything(t *testing.T) {
	rows := readCSV(t, fullEstate())
	kinds := []string{}
	for _, row := range rows {
		kinds = append(kinds, row["kind"])
	}
	if got := strings.Join(kinds, ","); got != "server,server,machine,machine,client,image,not scanned" {
		t.Fatalf("the rows are %s", got)
	}
	for i, want := range map[int]map[string]string{
		2: {"kind": "machine", "answer": "partly", "name": "box", "site": "paris", "service": "Debian 13", "tls": "not ready", "ssh": "ready", "data_at_rest": "unknown",
			"reasons": "TLS: OpenSSL 1.1.1 too old", "serves": "old.example:443", "checked": "0001-01-01T00:00:00Z", "tpm": "TPM 2.0 (Intel)", "certificates": "not ready",
			"certificate_lines": "web.example: RSA 2048 [used by nginx, running]", "vpn": "partly", "key_exchange": "PQ in some software", "certificate_or_host_key": "Classical",
			"pq_readiness": "Key exchange not ready", "later_check": "ready"},
		4: {"kind": "client", "answer": "ready", "name": "client 192.0.2.7", "site": "london", "service": "TLS", "runs_on": "box", "runs_on_answer": "partly",
			"checked": "2026-12-01T09:00:00Z", "key_exchange": "PQ only", "certificate_or_host_key": "Classical", "pq_readiness": "Ready"},
		6: {"kind": "not scanned", "answer": "unknown", "name": "gone.example port 443: refused"},
	} {
		for name, value := range want {
			if rows[i][name] != value {
				t.Errorf("row %d: %s is %q, want %q", i, name, rows[i][name], value)
			}
		}
		for name, value := range rows[i] {
			if want[name] != value {
				t.Errorf("row %d has %s %q, which is not wanted", i, name, value)
			}
		}
	}
	if err := WriteReadinessCSV(fullDisk{}, fullEstate()); err == nil {
		t.Error("a CSV that could not be written gave no error")
	}
}

// fullDisk is a file that nothing can be written to.
type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("the disk is full") }

func TestReadinessPageOfEverything(t *testing.T) {
	page := written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, fullEstate()) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page,
		`<b>Servers: 2</b>`, `<div>Key exchange: <span class="no">1 No PQ</span>`, `<span class="yes">1 PQ only</span></div>`, `<span class="no">1 Key exchange not ready</span>`,
		`<b>Machines: 2</b>`, `<div>Key exchange: <span class="no">0 No PQ</span> <span class="partly">1 PQ in some software</span>`, `<span class="partly">1 Key exchange not ready</span>`,
		`1 with no TLS or SSH software`,
		`<b>Container images: 1</b>`, `<div>Key exchange: <span class="no">1 No PQ</span> <span class="partly">0 PQ in some software</span>`, `</div>`,
		`<b>Clients: 1</b>`, `<option value="">All sites</option><option>london</option><option>paris</option>`)
	// The answers are in the words of every readable report.
	wantInOrder(t, page, `<div>TLS: <span class="no">not ready</span>, SSH: <span class="yes">ready</span>, VPN: <span class="partly">partly</span>, data at rest: <span class="unknown">unknown</span>, later check: <span class="yes">ready</span></div><div>TPM 2.0 (Intel)</div>`)
	images := page[strings.Index(page, "<b>Container images"):strings.Index(page, "<b>Clients")]
	wantNone(t, images, "PQ readiness:")
	wantNone(t, page, "The reports (")

	// With no sites there is no menu of them.
	wantNone(t, written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, readinessReport()) }), "All sites")
}

func TestOwnAnswers(t *testing.T) {
	report := fullEstate()
	if got := ownAnswers(report.Answers, report.Machines[0]); len(got) != 3 || got[0] != (ownAnswer{"VPN", "partly"}) || got[1].Name != "data at rest" {
		t.Errorf("got %v", got)
	}
	if got := ownAnswers(report.Answers, report.Machines[1]); len(got) != 0 {
		t.Errorf("a machine with no answers has %v", got)
	}
	for label, want := range map[string]string{"Data at rest": "data at rest", "VPN": "VPN", "X": "X", "": "", "A{": "A{"} {
		if got := midSentence(label); got != want {
			t.Errorf("midSentence(%q) = %q, want %q", label, got, want)
		}
	}
}

func TestReportCount(t *testing.T) {
	if got := reportCount(map[string][]int{"S": {1, 3, 0}, "M": {2}}); got != 3 {
		t.Errorf("got %d, want 3", got)
	}
}

// A developer's machine can have dozens of Go programs that are not ready.
func TestCrowdedReasons(t *testing.T) {
	program := func(name string) string { return "TLS: Go program " + name }
	reasons := []string{"first", program("a"), program("b"), "between", program("c"), program("d")}
	if got := shortenedReasons(list.All(), reasons); strings.Join(got, "|") != strings.Join(reasons, "|") {
		t.Errorf("one more than the limit: got %q", got)
	}
	got := shortenedReasons(list.All(), append(reasons, program("e"), "last"))
	want := []string{"first", program("a"), program("b"), "between", program("c"), "... and 2 more Go programs (all are listed with `--format` csv, html or json)", "last"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
