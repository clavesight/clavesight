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

	"github.com/clavesight/clavesight/mdtext"
	"github.com/clavesight/clavesight/scanner"
)

// WriteMarkdown writes the report as Markdown.
func WriteMarkdown(w io.Writer, report *scanner.Report) error {
	text := document{markdown: true}
	writeReport(&text, report)
	return writeOut(w, &text)
}

// mdHeading writes a heading of the given level (1 is the largest). The
// text report's headings are in capitals, which is how plain text marks a
// heading; Markdown has its own mark (#), so there they are in sentence
// case: "KEY EXCHANGE" becomes "Key exchange" (see sentenceCase).
func mdHeading(text *document, level int, title string) {
	fmt.Fprintf(text, "\n%s %s\n\n", strings.Repeat("#", level), mdtext.Escape(sentenceCase(title)))
}

// headingWords are the words of the headings that keep capitals of their
// own in sentence case: abbreviations, and names with their own spelling.
var headingWords = map[string]string{
	"TLS": "TLS", "SSH": "SSH", "IKE": "IKE", "PPTP": "PPTP", "VPN": "VPN",
	"HTTPS": "HTTPS", "PRF": "PRF", "CNG": "CNG", "IDS": "IDs",
	".NET": ".NET", "NET": "Net", "ORACLE": "Oracle", "OPENSSL": "OpenSSL",
	"SCHANNEL": "SChannel", "JAVA": "Java", "WINDOWS": "Windows",
}

// sentenceCase turns a heading in capitals into sentence case: the first
// word starts with a capital, the others are in small letters, except the
// words in headingWords. A heading already in sentence case (with a word
// all in small letters, such as "TLS 1.3 groups") and any words in brackets (such as "(SMTP)" or "(key
// derivation)") are left as they are.
func sentenceCase(title string) string {
	words, brackets, hasBrackets := strings.Cut(title, " (")
	list := strings.Fields(words)
	for _, word := range list {
		if strings.ToLower(word) == word && strings.ToUpper(word) != word {
			return title // already written in sentence case
		}
	}
	for i, word := range list {
		if fixed, found := headingWords[word]; found {
			list[i] = fixed
			continue
		}
		if strings.ToUpper(word) != word {
			continue // a word with small letters of its own, such as IKEv1
		}
		list[i] = strings.ToLower(word)
		if i == 0 {
			list[i] = strings.ToUpper(list[i][:1]) + list[i][1:]
		}
	}
	result := strings.Join(list, " ")
	if hasBrackets {
		result += " (" + brackets
	}
	return result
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
			fmt.Fprintf(text, "- **%s** %s\n", mdtext.Escape(row[0]), markdownVerdicts(row[1]))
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
				cells[i] = markdownVerdicts(row[i])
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
