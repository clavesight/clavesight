package output

// These tests check the readiness report (clavesight report) in text and Markdown.

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// readinessReport is a small readiness report, worst first as estate.Build
// sorts it.
func readinessReport() *estate.Report {
	return &estate.Report{
		Source: "results.jsonl",
		Made:   time.Date(2026, 12, 12, 8, 30, 0, 0, time.UTC),
		Servers: []estate.Item{
			{Name: "old.example:443", Service: "HTTPS", Answer: estate.No, Reasons: []string{"no TLS 1.3 (newest accepted is TLS 1.2)"},
				Summary: judgement.Summary{KeyExchange: judgement.Line{State: "No PQ", Reason: "no post-quantum key exchange"}, Certificate: judgement.Line{State: "Classical"}, Status: judgement.Line{State: "Key exchange not ready"}},
				RunsOn:  "box", RunsOnAnswer: estate.Partly, RunsOnKeyExchange: "PQ in some software"},
			{Name: "ready.example:443", Service: "HTTPS", Answer: estate.Yes, Reasons: []string{"accepts X25519MLKEM768"},
				Summary: judgement.Summary{KeyExchange: judgement.Line{State: "PQ only"}, Certificate: judgement.Line{State: "PQ"}, Status: judgement.Line{State: "Ready"}}},
		},
		Machines: []estate.Item{{Name: "box", Service: "Debian 13", Answer: estate.Partly,
			Answers: hostreport.NewAnswers(hostreport.AnswerTLS, estate.No, hostreport.AnswerSSH, estate.Yes, hostreport.AnswerCertificate, estate.No),
			Summary: judgement.Summary{KeyExchange: judgement.Line{State: "PQ in some software"}, Certificate: judgement.Line{State: "Classical"}, Status: judgement.Line{State: "Key exchange not ready"}},
			Reasons: []string{"TLS: OpenSSL 1.1.1 too old"}, Serves: []string{"old.example:443"},
			CertificateLines: []string{"web.example: RSA 2048 [used by nginx, running]"}}},
		NotScanned: []string{"gone.example port 443: refused"},
	}
}

func TestReadinessText(t *testing.T) {
	var out strings.Builder
	if err := WriteReadinessText(list.All(), &out, readinessReport()); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"CLAVESIGHT READINESS REPORT\n===========================",
		"Results file:  results.jsonl",
		"Made:          2026-12-12 08:30:00 UTC",
		"KEY EXCHANGE  NO PQ  ENCRYPTION OPTIONAL  CLASSICAL PREFERRED  UNKNOWN  PQ WITH FALLBACK  PQ ONLY  TOTAL",
		"KEY EXCHANGE  NO PQ  PQ IN SOME SOFTWARE  UNKNOWN  PQ IN ALL SOFTWARE  TOTAL",
		"PQ READINESS  KEY EXCHANGE NOT READY  UNKNOWN  CERTIFICATE NOT READY  READY  TOTAL",
		"SERVERS\n-------",
		"SERVER             SERVICE  KEY EXCHANGE  CERTIFICATE OR HOST KEY  PQ READINESS",
		"old.example:443    HTTPS    No PQ         Classical                Key exchange not ready",
		"Key exchange not ready  no post-quantum key exchange  box (PQ in some software)",
		// With no reason from the summary, the key exchange's own.
		"Ready                   accepts X25519MLKEM768",
		"  box (Debian 13)",
		"Key exchange:               PQ in some software",
		"Certificates and SSH keys:  Classical",
		"PQ readiness:               Key exchange not ready",
		"TLS:                        not ready",
		"Serves:                     old.example:443",
		"    Certificates and SSH keys found:",
		"      * TLS: OpenSSL 1.1.1 too old",
		"      * web.example: RSA 2048 [used by nginx, running]",
		"NOT SCANNED",
		"  * gone.example port 443: refused",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	if strings.Index(text, "old.example:443    HTTPS") > strings.Index(text, "ready.example") {
		t.Error("the servers without post-quantum should come first")
	}
	// No clients or images: no section for them.
	if strings.Contains(text, "CLIENTS") || strings.Contains(text, "CONTAINER IMAGES") {
		t.Errorf("an empty optional section is shown:\n%s", text)
	}
}

// TestReadinessEmpty: a results file with nothing in it says so, with the
// same placeholder as every report.
func TestReadinessEmpty(t *testing.T) {
	var out strings.Builder
	_ = WriteReadinessText(list.All(), &out, &estate.Report{Source: "empty.jsonl"})
	text := out.String()
	for _, want := range []string{"SERVERS\n-------\n  This section lists every server", "(none found)", "No server scans in the results file.", "Run \"clavesight host\""} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

func TestReadinessMarkdown(t *testing.T) {
	var out strings.Builder
	if err := WriteReadinessMarkdown(list.All(), &out, readinessReport()); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"# Clavesight readiness report", "## Servers", "## Machines", "### box (Debian 13)", "## Not scanned",
		"| old.example:443 | HTTPS | ❌ **No PQ** |", "| ready.example:443 | HTTPS | ✅ PQ only |",
		"- **Key exchange:** ⚠️ PQ in some software",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the Markdown lacks %q:\n%s", want, text)
		}
	}
}

// TestReadinessHostileNames: names, banners and reasons come from the
// machines scanned. In Markdown none of them may start a heading, a link,
// an image, raw HTML, a code span or a new table cell, and no format may
// pass a control code on.
func TestReadinessHostileNames(t *testing.T) {
	hostile := "evil\n# Heading\n[click](javascript:alert(1)) ![pic](http://e.example/x.png) <script>alert(1)</script> `code | cell \x1b[2J \r \u009b *bold* _it_ ~~gone~~ &amp; \\"
	item := estate.Item{Name: hostile, Service: hostile, Answer: estate.No, Reasons: []string{hostile}, RunsOn: hostile, Serves: []string{hostile},
		Summary: judgement.Summary{KeyExchange: judgement.Line{Reason: hostile}},
		TPM:     hostile, Answers: hostreport.NewAnswers(hostreport.AnswerCertificate, estate.No), CertificateLines: []string{hostile}}
	report := &estate.Report{Source: hostile, Servers: []estate.Item{item}, Machines: []estate.Item{item},
		Clients: []estate.Item{item}, Images: []estate.Item{item}, NotScanned: []string{hostile}}

	var text strings.Builder
	_ = WriteReadinessText(list.All(), &text, report)
	if strings.Contains(text.String(), "\x1b") {
		t.Error("the text passes control codes to the terminal")
	}

	// The web page and CSV may be looked at in a terminal too (cat, less).
	var page, table strings.Builder
	_ = WriteReadinessHTML(&page, report)
	_ = WriteReadinessCSV(&table, report)
	for name, written := range map[string]string{"web page": page.String(), "CSV": table.String()} {
		if strings.ContainsAny(written, "\x1b\r\u009b") || !strings.Contains(written, "evil") {
			t.Errorf("the %s passes control codes on, or lost the name", name)
		}
	}

	var out strings.Builder
	_ = WriteReadinessMarkdown(list.All(), &out, report)
	markdown := out.String()
	for _, bad := range []string{"\x1b", "\n# Heading", "](javascript", "![pic]", "<script>", "`code", "*bold*", "_it_", "~~gone~~", "&amp;"} {
		// An escaped character has a backslash before it, so only a match
		// with no backslash in front is a problem.
		if regexp.MustCompile(`(^|[^\\])` + regexp.QuoteMeta(bad)).MatchString(markdown) {
			t.Errorf("the Markdown contains %q unescaped:\n%s", bad, markdown)
		}
	}
	for _, line := range strings.Split(markdown, "\n") {
		if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "# Clavesight") && !strings.HasPrefix(line, "## ") && !strings.HasPrefix(line, "### evil") {
			t.Errorf("a heading that is not ours: %q", line)
		}
	}
}

// TestFullPageHasTheReadinessOverview: the overview at the top of "report
// --full" as a web page is the readiness page's own, with its boxes of
// totals, search, menus and sortable headings, and its rows link to their
// reports; the plain overview page and the text report share what they can.
func TestFullPageHasTheReadinessOverview(t *testing.T) {
	var full, plain, text strings.Builder
	if err := WriteReadinessFullHTML(list.All(), &full, readinessReport()); err != nil {
		t.Fatal(err)
	}
	_ = WriteReadinessHTML(&plain, readinessReport())
	_ = WriteReadinessFullText(list.All(), &text, readinessReport())

	page := full.String()
	for _, want := range []string{
		`class="overview"`, `class="total"`, `id="search"`, `id="show"`, `id="key-exchange"`, `id="overall"`,
		`<a href="#overview-S">Servers (2)</a>`, `<details class="facts guide"><summary>How to read this report</summary>`,
		`<button type="button">Ref</button>`, `<button type="button">Server</button>`, "old.example:443",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the full page lacks %q", want)
		}
		if !strings.Contains(plain.String(), want) {
			t.Errorf("the readiness page lacks %q", want)
		}
	}
	// The page has one script, the one its policy names (see scriptHash),
	// and it holds the overview's.
	if !strings.Contains(page, "sha256-"+scriptHash) || !strings.Contains(pageScript, overviewScript) {
		t.Error("the page script does not include the overview's")
	}
	if strings.Count(page, "<div")-strings.Count(page, "</div>") != 0 {
		t.Error("the full page's divs are not balanced")
	}
	if strings.Contains(text.String(), `id="search"`) {
		t.Error("only the web page has a search box")
	}
}

// TestOverviewRowsLinkToTheirReports: a row with a report is a link to it,
// a row without one is only its name.
func TestOverviewRowsLinkToTheirReports(t *testing.T) {
	piece, err := overviewHTML(readinessReport(), map[string][]int{"S": {2, 0}, "M": {3}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<a href="#part-2">old.example:443</a>`, `<a href="#part-3">box</a>`} {
		if !strings.Contains(piece, want) {
			t.Errorf("the overview lacks %q", want)
		}
	}
	if strings.Contains(piece, "<a href=\"#part-0\"") || strings.Contains(piece, ">ready.example:443</a>") {
		t.Error("a row with no report is linked")
	}
}
