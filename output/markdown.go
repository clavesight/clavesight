package output

// This file lays a scan report out as Markdown, to paste into a ticket, a
// wiki or a pull request. It has the same content, in the same order, as
// the text report: the writeXxx functions in text.go are shared, and the
// layout helpers there (heading, table, bullet and so on) call the
// functions here when the document is set to Markdown.
//
// Everything that comes from the machine scanned goes through
// mdtext.Escape, so it cannot make a link, an image, raw HTML or a new
// heading. Text written by clavesight itself (the headings) is escaped too,
// because some of them include scanned values such as a protocol version.

import (
	"fmt"
	"io"
	"strings"

	"github.com/clavesight/mdtext"
	"github.com/clavesight/scanner"
)

// WriteMarkdown writes the report as Markdown.
func WriteMarkdown(w io.Writer, report *scanner.Report) error {
	text := document{markdown: true}
	writeReport(&text, report)
	// The layout helpers each start and end with a blank line, so a few
	// places have two or three in a row. Markdown ignores the extras, but
	// the file reads better without them.
	tidy := text.String()
	for strings.Contains(tidy, "\n\n\n") {
		tidy = strings.ReplaceAll(tidy, "\n\n\n", "\n\n")
	}
	tidied := document{markdown: true}
	tidied.WriteString(tidy)
	return writeOut(w, &tidied)
}

// mdHeading writes a heading of the given level (1 is the largest). The
// text report's headings are in capitals; they are kept as they are.
func mdHeading(text *document, level int, title string) {
	fmt.Fprintf(text, "\n%s %s\n\n", strings.Repeat("#", level), mdtext.Escape(title))
}

// mdTable writes rows as Markdown. A list of "label: value" rows becomes a
// bullet list; anything else becomes a table, whose heading line is the
// first row if headed is true and blank otherwise (Markdown tables must
// have one).
func mdTable(text *document, rows [][]string, headed bool) {
	if len(rows) == 0 {
		note(text, "(none found)")
		return
	}

	if !headed && isLabelled(rows) {
		fmt.Fprintln(text)
		for _, row := range rows {
			fmt.Fprintf(text, "- **%s** %s\n", mdtext.Escape(row[0]), mdtext.Escape(row[1]))
		}
		fmt.Fprintln(text)
		return
	}

	columns := 0
	for _, row := range rows {
		columns = max(columns, len(row))
	}
	line := func(row []string) {
		cells := make([]string, columns)
		for i := range cells {
			if i < len(row) {
				cells[i] = mdtext.Escape(row[i])
			}
		}
		fmt.Fprintf(text, "| %s |\n", strings.Join(cells, " | "))
	}
	fmt.Fprintln(text)
	if headed {
		line(rows[0])
		rows = rows[1:]
	} else {
		line(nil)
	}
	fmt.Fprintf(text, "|%s\n", strings.Repeat("---|", columns))
	for _, row := range rows {
		line(row)
	}
	fmt.Fprintln(text)
}

// isLabelled is true if every row is a label ending in a colon and one
// value, such as {"Subject:", "CN=example"}.
func isLabelled(rows [][]string) bool {
	for _, row := range rows {
		if len(row) != 2 || !strings.HasSuffix(row[0], ":") {
			return false
		}
	}
	return true
}
