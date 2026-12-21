package output

// This file draws what every web report has at its top, so that the reports
// look and work alike: a title, one line that says what the report is of
// and when it was made, the details that do not fit in that line (folded
// away), then the answers in boxes (verdict.go), the toolbar with the
// search and the filter, and the contents. Text and Markdown keep their
// tables of facts: they have no folding.

import (
	"fmt"
	"html"
	"strings"
)

// headline says which fact of a report goes in the line under its title, and
// the words that come before its value there.
type headline struct{ label, prefix string }

// writeHeader writes a report's facts. On a web page the facts named by line
// go in one line, and the rest are folded away under what; in the other
// formats all of them are a table.
func writeHeader(text *document, rows [][]string, line []headline, what string) {
	if !text.html {
		table(text, 0, rows)
		return
	}
	var parts []string
	used := map[string]bool{}
	for _, shown := range line {
		for _, row := range rows {
			if row[0] == shown.label && row[1] != "" {
				parts = append(parts, shown.prefix+htmlText(row[1]))
				used[row[0]] = true
			}
		}
	}
	closeList(text)
	fmt.Fprintf(text, "<p class=\"meta\">%s</p>\n", strings.Join(parts, " · "))
	writeWarning(text)
	var rest [][]string
	for _, row := range rows {
		if !used[row[0]] {
			rest = append(rest, row)
		}
	}
	if len(rest) == 0 {
		return
	}
	// Folded away, as the user chose (2026-12-21); it is a matter of one word
	// to open it, below, if that is changed.
	// It stays open in the markup until the boxes or the first section
	// start (closeFacts), so that the other facts a report writes at its top
	// (the server name sent, say) are folded away with these.
	fmt.Fprintf(text, "<details class=\"facts\"><summary>%s</summary>\n", html.EscapeString(what))
	table(text, 0, rest)
	text.factsOpen = true
}

// closeFacts ends the folded facts of a report's header, if they are open.
func closeFacts(text *document) {
	if text.factsOpen {
		closeList(text)
		fmt.Fprintln(text, "</details>")
		text.factsOpen = false
	}
}

// writeToolbar writes the toolbar of a report's page: the search, the menu
// that filters by verdict, and the box that opens every section (search.js
// does the work). A page of several reports has one toolbar at the top,
// with its overview (overview.html), and none in the reports.
func writeToolbar(text *document) {
	if text.combined {
		return
	}
	fmt.Fprint(text, `<div class="toolbar">
<input id="page-search" type="search" placeholder="Search this report" aria-label="Search this report">
<select id="page-show" aria-label="Show"><option value="">Show: everything</option><option value="attention">Show: needs attention</option><option value="ready">Show: ready</option></select>
<label><input type="checkbox" id="showall"> Expand all sections and lists</label>
<span class="count"></span>
</div>
<p class="note" id="no-match" hidden>Nothing in this report matches.</p>
`)
}

// contentsEntry is one line of a contents list: the section's reference (its
// number, with the report's before it on a page of several), its title, and the
// number in the id its heading has.
type contentsEntry struct {
	ref, title string
	id         int
}

// contentsBlock is the contents of one report on a page: where it goes in
// the page, and its sections. It is put in when the page is finished, as
// the sections are not known before.
type contentsBlock struct {
	at      int
	entries []contentsEntry
}

// minContents is how many sections a report has to have, more than, to get
// a contents list: a short report needs none.
const minContents = 4

// contentsList is the contents of one report: a link to each section, in the
// order they come, with their names in sentence case ("What was searched")
// so the list is easy to read.
func contentsList(entries []contentsEntry) string {
	var list strings.Builder
	list.WriteString("<nav class=\"contents\">\n<p class=\"label\"><strong>Contents</strong></p>\n<ul>\n")
	for _, entry := range entries {
		fmt.Fprintf(&list, "<li><a href=\"#section-%d\">%s. %s</a></li>\n", entry.id, html.EscapeString(entry.ref), html.EscapeString(oneLine(sentenceCase(entry.title))))
	}
	list.WriteString("</ul>\n</nav>\n")
	return list.String()
}

// shareWithCare warns that a report lists weaknesses.
const shareWithCare = "This report describes weaknesses in the systems it covers, so think before sharing or saving."

// writeWarning writes the warning to share a report with care, as a yellow
// box with an icon, under the report's title. A report in a card has none:
// the page it is on has one.
func writeWarning(text *document) {
	if text.combined {
		return
	}
	fmt.Fprintf(text, "<div class=\"warning\"><span class=\"icon\" aria-hidden=\"true\">⚠</span> <strong>Share with care.</strong> %s</div>\n", htmlText(shareWithCare))
}

// howToReadReport explains the answers at the top of a host, server or
// client report. The readiness report has its own words (readiness.go).
const howToReadReport = "\"Harvest now, decrypt later\" says whether traffic recorded today could be read by a future " +
	"quantum computer, which depends on the key exchange. The certificate or host key says whether its identity " +
	"could be forged once such a computer exists. \"Overall\" counts both. Green means ready, amber partly ready, " +
	"red not ready and grey unknown. The search box and the Show menu find rows, and the contents list jumps to a section."

// writeHowToRead writes the folded explanation of how to read a report,
// under its details, if the report is not in a card.
func writeHowToRead(text *document, words string) {
	if text.combined {
		return
	}
	closeList(text)
	fmt.Fprintf(text, "<details class=\"facts\"><summary>How to read this report</summary>\n<p class=\"note\">%s</p>\n</details>\n", htmlText(words))
}
