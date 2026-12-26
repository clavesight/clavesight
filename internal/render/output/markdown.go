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
	"regexp"
	"strings"
	"unicode"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/render/mdtext"
	"github.com/clavesight/clavesight/internal/subject"
)

// WriteMarkdown writes the report as Markdown.
func WriteMarkdown(subjects subject.Set, w io.Writer, report *netreport.Server) error {
	text := document{subjects: subjects, markdown: true}
	writeReport(&text, report)
	return writeOut(w, &text)
}

// mdHeading writes a heading of the given level (1 is the largest), as it is
// given. The text report's own headings are in capitals, which is how plain
// text marks a heading; Markdown has its own mark (#), so whoever writes one
// of those puts it in sentence case first ("KEY EXCHANGE" becomes "Key
// exchange", see sentenceCase). A heading that is a name must not be: a
// Windows machine's is in capitals.
func mdHeading(text *document, level int, title string) {
	anchor := mdAnchor(text, title)
	if text.contents && level == 2 {
		// A section of a report with a table of contents (the host
		// report): remember it, and where the first one starts, which is
		// where the contents go (see writeOut).
		if text.contentsAt < 0 {
			text.contentsAt = text.Len()
		}
		text.sections = append(text.sections, title)
		text.anchors = append(text.anchors, anchor)
	}
	fmt.Fprintf(text, "\n%s %s\n\n", strings.Repeat("#", level), mdtext.Escape(title))
}

// mdAnchor gives the link target that GitHub, GitLab and most other
// Markdown viewers make for a heading, so the table of contents can link
// to it: the heading in small letters, with each space made a hyphen and
// everything but letters, digits, hyphens and underscores left out
// ("TLS and SSH software" becomes "tls-and-ssh-software"). Each heading
// must pass through here, in order, because a heading that repeats an
// earlier one gets "-1" added, then "-2", and so on.
func mdAnchor(text *document, heading string) string {
	var slug strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r == ' ':
			slug.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			slug.WriteRune(r)
		}
	}
	anchor := slug.String()
	if text.slugs == nil {
		text.slugs = map[string]int{}
	}
	if used := text.slugs[anchor]; used > 0 {
		text.slugs[anchor]++
		return fmt.Sprintf("%s-%d", anchor, used)
	}
	text.slugs[anchor] = 1
	return anchor
}

// mdContents is the table of contents of a Markdown report: a list of
// links to its sections, named as the headings are.
func mdContents(sections, anchors []string) string {
	var list strings.Builder
	list.WriteString("\n**Contents**\n\n")
	for i, title := range sections {
		fmt.Fprintf(&list, "- [%s](#%s)\n", mdtext.Escape(title), anchors[i])
	}
	list.WriteString("\n")
	return list.String()
}

// headingWords are the words of the headings that keep capitals of their
// own in sentence case: abbreviations, and names with their own spelling.
var headingWords = map[string]string{
	"TLS": "TLS", "SSH": "SSH", "IKE": "IKE", "PPTP": "PPTP", "VPN": "VPN",
	"HTTPS": "HTTPS", "PRF": "PRF", "CNG": "CNG", "IDS": "IDs",
	".NET": ".NET", "NET": "Net", "ORACLE": "Oracle", "OPENSSL": "OpenSSL",
	"SCHANNEL": "SChannel", "JAVA": "Java", "WINDOWS": "Windows", "QUIC": "QUIC",
	"ID": "ID", "PQ": "PQ",
	// Windows registry values, which are columns of the .NET Framework's table.
	"SYSTEMDEFAULTTLSVERSIONS": "SystemDefaultTlsVersions", "SCHUSESTRONGCRYPTO": "SchUseStrongCrypto",
}

// headingNames are the headings that are a name as a whole, though their words
// are ordinary ones in other headings ("Disk and boot").
var headingNames = map[string]string{"SECURE BOOT": "Secure Boot", ".NET FRAMEWORK": ".NET Framework"}

// sentenceCase turns a heading in capitals into sentence case: the first
// word starts with a capital, the others are in small letters, except the
// words in headingWords. A heading already in sentence case (with a word
// all in small letters, such as "TLS 1.3 groups") and any words in brackets (such as "(SMTP)" or "(key
// derivation)") are left as they are.
func sentenceCase(title string) string {
	if name, found := headingNames[title]; found {
		return name
	}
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
			list[i] = capitalise(list[i])
		}
	}
	result := strings.Join(list, " ")
	if hasBrackets {
		result += " (" + brackets
	}
	return result
}

// columnNames gives a table's column names as Markdown and the web page write
// them. The code writes them in capitals, which is how plain text marks them; a
// format with headings of its own has every heading in sentence case, a table's
// like a section's.
func columnNames(names []string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = sentenceCase(name)
	}
	return out
}

// namedInText finds the headings and columns that Clavesight's own sentences
// name in capitals ("see PROBLEMS", "the IN USE BY column").
var namedInText = regexp.MustCompile(`\b(?:PROBLEMS|SERVER SETTINGS|CERTIFICATES AND KEYS|WHAT WAS SEARCHED|IN USE BY|PATH column|REASON column)\b`)

// namesInSentenceCase writes those as the headings they name are written in
// Markdown and on the web page ("see Problems"), so that they can be found.
func namesInSentenceCase(sentence string) string {
	return namedInText.ReplaceAllStringFunc(sentence, func(name string) string {
		if column, found := strings.CutSuffix(name, " column"); found {
			return sentenceCase(column) + " column"
		}
		return sentenceCase(name)
	})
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
		line(columnNames(rows[0]))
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
