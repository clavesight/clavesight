package output

// This file lays a scan report out as one self-contained web page, for a
// browser, an email attachment or a file share. It has the same content, in
// the same order, as the text report: the writeXxx functions in text.go are
// shared, and the layout helpers there (heading, table, bullet and so on)
// call the functions here when the document is set to html.
//
// The page is a single file. Its few styles are in the page itself, and it
// has no script, no images and no links, so it opens anywhere, with no
// server and no internet connection. It also says so to the browser: the
// Content-Security-Policy line forbids everything but those styles, so even
// a mistake in the escaping below could not run a script or load anything.
//
// Everything that comes from the machine scanned goes through
// html.EscapeString. The classification words (recommended, acceptable,
// non-compliant) are coloured, but never by colour alone: the word is still
// there for anyone who cannot see the colour.

import (
	"fmt"
	"html"
	"io"
	"strings"

	"github.com/clavesight/clavesight/scanner"
)

// WriteHTML writes the report as a web page.
func WriteHTML(w io.Writer, report *scanner.Report) error {
	text := document{html: true}
	writeReport(&text, report)
	return writeOut(w, &text)
}

// pageStart and pageEnd go around the report. %s in pageStart is the
// page's title, already escaped.
const pageStart = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>%s</title>
<style>
body { font-family: system-ui, sans-serif; line-height: 1.4; max-width: 70rem; margin: 1.5rem auto; padding: 0 1rem; color: #1b1f24; background: #fff; }
h1 { font-size: 1.6rem; margin-top: 2rem; }
h2 { font-size: 1.15rem; margin-top: 1.8rem; padding-bottom: 0.2rem; border-bottom: 1px solid #c8ccd0; }
h3 { font-size: 1rem; margin-top: 1.2rem; }
table { border-collapse: collapse; margin: 0.5rem 0 1rem; font-size: 0.9rem; }
th, td { text-align: left; vertical-align: top; padding: 0.25rem 0.8rem 0.25rem 0; border-bottom: 1px solid #e3e5e8; overflow-wrap: break-word; }
thead th { border-bottom: 2px solid #c8ccd0; }
table.details th { font-weight: 600; white-space: nowrap; }
p.note { color: #57606a; }
li { margin: 0.15rem 0; overflow-wrap: break-word; }
.recommended { color: #1a7f37; font-weight: 600; }
.acceptable { color: #9a6700; font-weight: 600; }
.non-compliant, .unclassified { color: #cf222e; font-weight: 600; }
@media (prefers-color-scheme: dark) {
  body { color: #e6edf3; background: #0d1117; }
  h2, th, td, thead th { border-color: #30363d; }
  p.note { color: #8b949e; }
  .recommended { color: #3fb950; }
  .acceptable { color: #d29922; }
  .non-compliant, .unclassified { color: #f85149; }
}
</style>
</head>
<body>
`

const pageEnd = `</body>
</html>
`

// writeHTMLPage writes the finished report between the start and end of
// the page.
func writeHTMLPage(w io.Writer, text *document) error {
	closeList(text)
	title := text.pageTitle
	if title == "" {
		title = "Clavesight report"
	}
	page := fmt.Sprintf(pageStart, html.EscapeString(title)) + text.String() + pageEnd
	_, err := io.WriteString(w, printable(page))
	return err
}

// classWords are the words a classification starts with. A cell that
// starts with one, followed by nothing, " (" (its reason) or ";" (more
// after it, as in the host report's COMPLIANCE column: "non-compliant; also
// allows: ..."), has it coloured. This means a scanned name that happens
// to begin with the word is coloured too; that changes only its colour.
var classWords = []string{"recommended", "acceptable", "non-compliant", "unclassified"}

// summaryColours colours the words of the two summary lines at the top of a
// TLS report, using the same green, amber and red as the classifications.
// The first match wins, so a longer phrase comes before a shorter one that
// starts the same way. "not yet" is red when there is no post-quantum key
// exchange at all, and amber when the key exchange is fine and only the
// certificate holds it back (match is what the cell must start with, word is
// the part that is coloured). Like classWords, this colours any cell that
// starts with the phrase; the word itself is always still there.
var summaryColours = []struct{ match, word, class string }{
	{"not yet (no post-quantum", "not yet", "non-compliant"},
	{"not yet", "not yet", "acceptable"},
	{"partly protected", "partly protected", "acceptable"},
	{"protected", "protected", "recommended"},
	{"exposed", "exposed", "non-compliant"},
	{"PQC safe", "PQC safe", "recommended"},
	{"PQC capable", "PQC capable", "recommended"},
}

// htmlText makes a value from the scan safe to put in the page: control
// characters and line breaks become spaces, and < > & and quotes are
// escaped. A classification word at the start is coloured.
func htmlText(value string) string {
	flat := oneLine(value)
	for _, word := range classWords {
		if flat == word || strings.HasPrefix(flat, word+" (") || strings.HasPrefix(flat, word+";") {
			return `<span class="` + word + `">` + word + `</span>` + html.EscapeString(flat[len(word):])
		}
	}
	for _, colour := range summaryColours {
		if strings.HasPrefix(flat, colour.match) {
			return `<span class="` + colour.class + `">` + colour.word + `</span>` + html.EscapeString(flat[len(colour.word):])
		}
	}
	return html.EscapeString(flat)
}

// closeList ends the bullet list, if one is open. Every other helper calls
// it first, so that consecutive bullets are one list.
func closeList(text *document) {
	if text.inList {
		fmt.Fprintln(text, "</ul>")
		text.inList = false
	}
}

// htmlHeading writes a heading of the given level (1 is the largest).
func htmlHeading(text *document, level int, title string) {
	closeList(text)
	fmt.Fprintf(text, "<h%d>%s</h%d>\n", level, html.EscapeString(oneLine(title)), level)
}

// htmlParagraph writes a paragraph. The class is "label" (bold: it
// introduces the table below), "note" (a short explanation) or none.
func htmlParagraph(text *document, class, words string) {
	closeList(text)
	switch class {
	case "label":
		fmt.Fprintf(text, "<p class=\"label\"><strong>%s</strong></p>\n", html.EscapeString(oneLine(words)))
	case "note":
		fmt.Fprintf(text, "<p class=\"note\">%s</p>\n", html.EscapeString(oneLine(words)))
	default:
		fmt.Fprintf(text, "<p>%s</p>\n", htmlText(words))
	}
}

// htmlBullet writes one item of a bullet list, opening the list if needed.
func htmlBullet(text *document, line string) {
	if !text.inList {
		fmt.Fprintln(text, "<ul>")
		text.inList = true
	}
	fmt.Fprintf(text, "<li>%s</li>\n", htmlText(line))
}

// htmlTable writes rows as a table. A list of "label: value" rows becomes a
// two-column table with the labels as row headings. Anything else is a
// table whose heading row is the first row, if headed is true, and has no
// heading row otherwise.
func htmlTable(text *document, rows [][]string, headed bool) {
	closeList(text)
	if len(rows) == 0 {
		htmlParagraph(text, "note", "(none found)")
		return
	}

	if !headed && isLabelled(rows) {
		fmt.Fprintln(text, `<table class="details">`)
		for _, row := range rows {
			fmt.Fprintf(text, "<tr><th scope=\"row\">%s</th><td>%s</td></tr>\n", html.EscapeString(oneLine(row[0])), htmlText(row[1]))
		}
		fmt.Fprintln(text, "</table>")
		return
	}

	fmt.Fprintln(text, "<table>")
	if headed {
		fmt.Fprint(text, "<thead><tr>")
		for _, cell := range rows[0] {
			fmt.Fprintf(text, "<th scope=\"col\">%s</th>", html.EscapeString(oneLine(cell)))
		}
		fmt.Fprintln(text, "</tr></thead>")
		rows = rows[1:]
	}
	fmt.Fprintln(text, "<tbody>")
	for _, row := range rows {
		fmt.Fprint(text, "<tr>")
		for _, cell := range row {
			fmt.Fprintf(text, "<td>%s</td>", htmlText(cell))
		}
		fmt.Fprintln(text, "</tr>")
	}
	fmt.Fprintln(text, "</tbody>")
	fmt.Fprintln(text, "</table>")
}
