package output

// This file writes the readiness report followed by the full report of
// everything in it (clavesight report --full): the overview first, as a
// reader of many reports needs to know which to read. As Markdown or a web
// page each report is under a heading naming what it is of, as in a combined
// page (combined.go), and the web page's overview links down to it. As plain
// text each report keeps its own title.

import (
	"fmt"
	"io"

	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
)

// WriteReadinessFullText writes the overview and every report as plain text.
func WriteReadinessFullText(subjects subject.Set, w io.Writer, report *estate.Report) error {
	return writeReadinessFull(w, report, &document{subjects: subjects})
}

// WriteReadinessFullMarkdown writes the overview and every report as one
// Markdown document.
func WriteReadinessFullMarkdown(subjects subject.Set, w io.Writer, report *estate.Report) error {
	return writeReadinessFull(w, report, &document{subjects: subjects, markdown: true})
}

// WriteReadinessFullHTML writes the overview and every report as one web
// page. It is drawn like the other reports, not like the overview's own page
// (readiness_html.go); the page's script gives its overview a search box and
// sortable headings, and shortens long cells.
func WriteReadinessFullHTML(subjects subject.Set, w io.Writer, report *estate.Report) error {
	return writeReadinessFull(w, report, &document{subjects: subjects, html: true})
}

// writeReadinessFull writes the overview and the reports into text.
func writeReadinessFull(w io.Writer, report *estate.Report, text *document) error {
	items := report.Reports()

	// The number of each result's report, for the overview to link to.
	numbers := map[*results.Record]int{}
	for i, item := range items {
		numbers[item.Record] = i + 1
	}
	linked := func(lines []estate.Item) []int {
		parts := make([]int, len(lines))
		for i, line := range lines {
			parts[i] = numbers[line.Record]
		}
		return parts
	}
	writeReadiness(text, report, &readinessLinks{
		servers: linked(report.Servers), machines: linked(report.Machines), clients: linked(report.Clients)})

	for i, item := range items {
		if text.html || text.markdown {
			partHeading(text, i+1, item.Name)
			text.combined = true // the heading takes the place of the title
		} else {
			fmt.Fprintln(text)
		}
		switch record := item.Record; record.Kind {
		case results.KindServer:
			writeReport(text, record.Server)
		case results.KindClient:
			writeClientReport(text, record.Client)
		case results.KindHost:
			writeHostReport(text, record.Host)
		}
		text.combined = false
	}
	return writeOut(w, text)
}
