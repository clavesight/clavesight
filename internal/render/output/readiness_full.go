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
// page. The overview is the readiness page's own (readiness_html.go), with
// its boxes, search, menus and sorting; each row links to its report.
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
	overview := ""
	if text.html {
		var err error
		overview, err = overviewHTML(report, map[string][]int{
			"S": linked(report.Servers), "M": linked(report.Machines), "C": linked(report.Clients)})
		if err != nil {
			return err
		}
	}
	writeReadiness(text, report, overview)

	for i, item := range items {
		if text.html {
			// Each report is in a box of its own, so that the overview's
			// filters can hide the reports of the rows they hide.
			// The box is a card with a stripe that says the overall answer
			// and a band with its title, and a way back to the overview.
			closeSection(text)
			fmt.Fprintf(text, "<div class=\"report card %s\" data-part=\"%d\">\n<div class=\"band\">\n", overallClass(item), i+1)
		}
		if text.html || text.markdown {
			partHeading(text, i+1, item.Name)
			text.combined = true // the heading takes the place of the title
			if text.html {
				fmt.Fprintln(text, "<a href=\"#overview\">↑ Overview</a>\n</div>")
			}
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
		if text.html {
			closeSection(text)
			fmt.Fprintln(text, "</div>")
		}
	}
	return writeOut(w, text)
}
