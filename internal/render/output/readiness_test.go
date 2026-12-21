package output

// These tests check the readiness report (clavesight report) in text and Markdown.

import (
	"regexp"
	"strings"
	"testing"
	"time"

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
				HarvestNow: "exposed", HarvestReason: "no post-quantum key exchange", Proof: "not post-quantum", Overall: "not yet",
				RunsOn: "box", RunsOnAnswer: estate.Partly, RunsOnHarvestNow: "partly protected"},
			{Name: "ready.example:443", Service: "HTTPS", Answer: estate.Yes, Reasons: []string{"accepts X25519MLKEM768"},
				HarvestNow: "protected", Proof: "post-quantum", Overall: "PQC safe"},
		},
		Machines: []estate.Item{{Name: "box", Service: "Debian 13", Answer: estate.Partly, TLS: estate.No, SSH: estate.Yes,
			HarvestNow: "partly protected", Proof: "not post-quantum", Overall: "not yet",
			Reasons: []string{"TLS: OpenSSL 1.1.1 too old"}, Serves: []string{"old.example:443"},
			Certificates: estate.No, CertificateLines: []string{"web.example: RSA 2048 [used by nginx, running]"}}},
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
		"HARVEST NOW  EXPOSED  PARTLY PROTECTED  UNKNOWN  PROTECTED  TOTAL",
		"OVERALL   NOT YET  UNKNOWN  PQC CAPABLE  PQC SAFE  TOTAL",
		"SERVERS\n-------",
		"SERVER             SERVICE  HARVEST NOW  CERTIFICATE OR HOST KEY  OVERALL",
		"old.example:443    HTTPS    exposed      not post-quantum         not yet",
		"not yet   no post-quantum key exchange  box (partly protected)",
		// With no reason from the summary, the key exchange's own.
		"PQC safe  accepts X25519MLKEM768",
		"  box (Debian 13)",
		"Harvest now, decrypt later:  partly protected",
		"Certificates:                not post-quantum",
		"Overall:                     not yet",
		"TLS:                         not ready",
		"Serves:                      old.example:443",
		"    Certificates found:",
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
		t.Error("the exposed servers should come first")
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
	for _, want := range []string{"SERVERS\n-------\n  Every server", "(none found)", "No server scans in the results file.", "Run \"clavesight host\""} {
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
		"| old.example:443 | HTTPS | ❌ **exposed** |", "| ready.example:443 | HTTPS | ✅ protected |",
		"- **Harvest now, decrypt later:** ⚠️ partly protected",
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
		HarvestReason: hostile,
		TPM:           hostile, Certificates: estate.No, CertificateLines: []string{hostile}}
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

// TestFullPageOverviewCanBeSearchedAndSorted: the overview at the top of
// "report --full" as a web page has a search box, sortable headings and a
// block for each machine the search can hide; the overview's plain page
// and the other formats have none of these.
func TestFullPageOverviewCanBeSearchedAndSorted(t *testing.T) {
	var full, plain, text strings.Builder
	if err := WriteReadinessFullHTML(list.All(), &full, readinessReport()); err != nil {
		t.Fatal(err)
	}
	_ = WriteReadinessHTML(&plain, readinessReport())
	_ = WriteReadinessFullText(list.All(), &text, readinessReport())

	page := full.String()
	for _, want := range []string{
		`id="overview-search"`,
		`<table data-overview>`,
		`<button type="button" class="sort">SERVER</button>`,
		`<div class="machine">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the full page lacks %q", want)
		}
	}
	// The script is the page's only one, so it must be the one the page's
	// policy names (see scriptHash) and must know the search box.
	if !strings.Contains(page, "sha256-"+scriptHash) || !strings.Contains(pageScript, "overview-search") {
		t.Error("the page script does not handle the overview's search box")
	}
	if strings.Count(page, "<div")-strings.Count(page, "</div>") != 0 {
		t.Error("the full page's divs are not balanced")
	}
	if strings.Contains(plain.String(), "overview-search") || strings.Contains(text.String(), "overview-search") {
		t.Error("only the full web page has the overview's search box")
	}
}
