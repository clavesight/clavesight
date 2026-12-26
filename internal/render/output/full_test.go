package output

// Tests of the overview followed by every report ("report --full"), and of
// the small things that only show when several are in one document.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// withReports is readinessReport with a report behind a server, a machine and
// a client.
func withReports() *estate.Report {
	report := fullEstate()
	report.Servers[0].Record = &results.Record{Kind: results.KindServer, Server: tlsExample()}
	report.Machines[0].Record = &results.Record{Kind: results.KindHost, Host: &hostreport.Report{Machine: hostreport.Machine{HostName: "box"}, DiskSearch: &hostreport.DiskSearch{}}}
	report.Clients[0].Record = &results.Record{Kind: results.KindClient, Client: tlsClientExample()}
	return report
}

func TestFullReport(t *testing.T) {
	text := written(t, func(out *strings.Builder) error { return WriteReadinessFullText(list.All(), out, withReports()) })
	wantInOrder(t, text, "CLAVESIGHT READINESS REPORT\n", "\n\nCLAVESIGHT REPORT\n====", "\n\nCLAVESIGHT HOST REPORT\n====", "\n\nCLAVESIGHT CLIENT REPORT\n====")
	wantNone(t, text, "#part-", "old.example:443\n\n") // the reports keep their own titles

	markdown := written(t, func(out *strings.Builder) error { return WriteReadinessFullMarkdown(list.All(), out, withReports()) })
	checkMarkdownIsSafe(t, markdown)
	wantInOrder(t, markdown, "# Clavesight readiness report\n", "\n# old.example:443\n", "- **Target:** example.test", "\n# box\n", "- **Machine:** box", "\n# client 192.0.2.7\n", "- **Client:** 192.0.2.7")
	wantNone(t, markdown, "<a ", "<div", "# Clavesight report", "# Clavesight host report", "# Clavesight client report")

	page := written(t, func(out *strings.Builder) error { return WriteReadinessFullHTML(list.All(), out, withReports()) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `class="overview"`, `<a href="#part-1">old.example:443</a>`, `<a href="#part-2">box</a>`, `<a href="#part-3">client 192.0.2.7</a>`,
		"<div class=\"report card no\" data-part=\"1\">\n<div class=\"band\">\n<h1 id=\"part-1\">old.example:443</h1>\n<a href=\"#overview\">↑ Overview</a>\n</div>\n",
		`<h2>1.1. `, "</div>\n</details>\n</section>\n</div>\n<div class=\"report card partly\" data-part=\"2\">", `<h2>2.1. `, "</div>\n</details>\n</section>\n</div>\n<div class=\"report card yes\" data-part=\"3\">",
		`<h2>3.1. `, "</div>\n</details>\n</section>\n</div>\n<script>")
	// The machine's sections all start closed; the first of each of the others is open.
	if n := strings.Count(page, ` open>`); n != 3 {
		t.Errorf("%d sections are open, want the first of the overview's, of the server's and of the client's", n)
	}
	if strings.Count(page, "<div") != strings.Count(page, "</div>") || strings.Count(page, "<details") != strings.Count(page, "</details>") ||
		strings.Count(page, "<section") != strings.Count(page, "</section>") {
		t.Error("the page's elements are not balanced")
	}
}

// A list in the page before the overview is ended first.
func TestListsEndBeforeOtherParts(t *testing.T) {
	report := readinessReport()
	got := drawn(document{html: true, combined: true}, func(d *document) { bullet(d, "a"); writeReadiness(d, report, "THE OVERVIEW") })
	wantInOrder(t, got, "</tbody>\n</table>\n", "THE OVERVIEW")
	got = drawn(document{html: true, combined: true}, func(d *document) { bullet(d, "a"); summaryBoxes(d, nil) })
	wantInOrder(t, got, "</tbody>\n</table>\n<div class=\"boxes\">")
	got = drawn(document{html: true}, func(d *document) { heading(d, "ONE"); bullet(d, "a"); closeSection(d) })
	wantInOrder(t, got, "</tbody>\n</table>\n</div>\n</details>\n")
	got = drawn(document{html: true}, func(d *document) { bullet(d, "a"); table(d, 0, [][]string{{"b"}}) })
	wantInOrder(t, got, "</tbody>\n</table>\n<table>\n")
}

// A check added later has a column at the end; the ones that have a column
// already get no second one.
func TestCSVColumns(t *testing.T) {
	text := written(t, func(out *strings.Builder) error { return WriteReadinessCSV(out, fullEstate()) })
	header, _, _ := strings.Cut(text, "\n")
	if !strings.HasSuffix(header, ",vpn,key_exchange,certificate_or_host_key,pq_readiness,later_check") || strings.Count(header, "vpn") != 1 || strings.Count(header, "data_at_rest") != 1 {
		t.Errorf("the columns are %s", header)
	}
}

// A total is as bad as the items it counts, not as others in the section.
func TestNotReadyBoxCountsItsOwn(t *testing.T) {
	items := []estate.Item{
		{Summary: summaryOf(judgement.NoPQ, "", "", judgement.Unknown)},
		{Summary: summaryOf(judgement.ClassicalPreferred, "", "", judgement.KeyExchangeNotReady)},
	}
	for _, box := range pageSection("", "", "", "", "S", items).Overall {
		if box.Word == judgement.KeyExchangeNotReady && box.Class != "partly" {
			t.Errorf("the box is %q", box.Class)
		}
	}
}

// Text shows how deep a heading is by its indent, with one blank line above.
func TestNestedHeadingsInText(t *testing.T) {
	got := drawn(document{topic: topicState{section: subject.SectionDiskBoot, drawing: true}}, func(d *document) {
		heading(d, "DISKS")
		note(d, "n1")
		subheading(d, "/dev/sda")
		note(d, "n2")
		heading(d, "BOOT")
		note(d, "n3")
	})
	want := "\nDISK AND BOOT\n-------------\n  This section covers how this machine protects its disks and its start-up.\n\n  DISKS\n    n1\n\n    /dev/sda\n      n2\n\n  BOOT\n    n3\n"
	wantText(t, "a topic", got, want)
	wantText(t, "a banner", drawn(document{}, func(d *document) { banner(d, "X", "") }), "\n#####\n# X #\n#####\n")
}

// A row with no HTTP/3 scan is one row.
func TestOneRowForAServer(t *testing.T) {
	if got := withHTTP3([]Part{{Server: tlsExample()}, {Name: "x"}}); len(got) != 2 {
		t.Errorf("got %d rows, want 2", len(got))
	}
}
