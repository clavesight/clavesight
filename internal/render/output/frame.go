package output

// This file draws what every web report has at its top, so that the reports
// look and work alike: a title, one line that says what the report is of
// and when it was made, the details that do not fit in that line (folded
// away), then the answers in boxes (verdict.go), the toolbar with the
// search and the filter, and the contents. Text and Markdown keep their
// tables of facts: they have no folding.

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"slices"
	"strings"
)

//go:embed warning.js
var warningJS string

// headline says which fact of a report goes in the line under its title, and
// the words that come before its value there.
type headline struct{ label, prefix string }

// writeHeader writes a report's facts. On a web page the facts named by line
// go in one line, and the rest are folded away under what; in the other
// formats all of them are a table. What the policy file does not trust has a
// line of its own on a web page, in the colour of the text: it changes every
// answer below it, and must not be missed.
func writeHeader(text *document, rows [][]string, line []headline, what string) {
	rows = slices.DeleteFunc(rows, func(row []string) bool { return row[0] == notTrustedLabel && row[1] == "" })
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
	var rest [][]string
	for _, row := range rows {
		if row[0] == notTrustedLabel {
			fmt.Fprintf(text, "<p class=\"not-trusted\"><strong>%s</strong> %s</p>\n", notTrustedLabel, htmlText(row[1]))
		} else if !used[row[0]] {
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

// Warning says what a web report shows to warn that it should be shared with
// care.
type Warning int

const (
	// WarningRandom shows the usual warning, and the page changes it to one of
	// the others (warningPhrases) each time it is opened.
	WarningRandom Warning = iota
	// WarningFixed always shows the usual warning, the first of warningPhrases.
	WarningFixed
	// WarningNone shows no warning.
	WarningNone
	// WarningCustom shows the text given to SetCustomWarning, as plain text.
	WarningCustom
)

// warning is what the reports written from now on show. The command line sets
// it once, before any report is written (SetWarning); it is not changed
// while one is being written. A package setting spares every Write function
// an argument that only web reports use.
var warning = WarningRandom

// warningText is the words of WarningCustom.
var warningText string

// SetWarning chooses the warning that web reports show: the random one, the
// usual one or none. To show other words, use SetCustomWarning.
func SetWarning(w Warning) { warning = w }

// SetCustomWarning makes web reports show these words as their warning, for
// an organisation with a wording of its own. They are plain text: a "<" is
// shown as "<", never read as markup, so nothing given here can add to the
// page (the page's script is the only one allowed to run). The page never
// changes them.
func SetCustomWarning(text string) {
	warning = WarningCustom
	warningText = text
}

// warningPhrases are the words of the warning. The first is the usual one,
// written into the page; with WarningRandom the page's script swaps in one of
// them, chosen at random each time the page is opened, to catch the eye of
// a reader who has stopped seeing the usual one. Text between ** ** is bold.
// Each is plain text, with no markup, as the script writes it into the page
// with textContent (see warning.js; TestWarningPhrasesAreText checks them).
var warningPhrases = []string{
	"**Share with care.** This report describes weaknesses in the systems it covers, so think before sharing or saving.",
	"**Share with care.** This report is a map of where the doors are unlocked, so choose who gets a copy.",
	"**Mind where this goes.** Everything here is as useful to an attacker as it is to you.",
	"**Check the recipient twice.** A list of weak spots is a gift to the wrong reader.",
	"**Not for the shared folder.** Please keep this out of email threads, chat channels and any screenshot you would not show a stranger.",
	"**Share on purpose.** What you do with this page matters as much as what it says.",
	"**Handle with care.** This report is only as private as the last place you put it.",
	"In the right hands, a fix list. In the wrong hands, a way in. **Share with care.**",
	"**This report knows where the cracks are.** Be picky about who else does.",
}

// warningMarkup turns a phrase into HTML: the text between ** ** in <strong>.
func warningMarkup(phrase string) string {
	var out strings.Builder
	for i, piece := range strings.Split(phrase, "**") {
		if i%2 == 1 {
			out.WriteString("<strong>" + htmlText(piece) + "</strong>")
		} else {
			out.WriteString(htmlText(piece))
		}
	}
	return out.String()
}

// warningScript is the script that swaps in a random phrase. It reads the
// phrases from warningPhrases, so that they are written once, and builds the
// page's elements with createElement and textContent, never innerHTML.
func warningScript() string {
	list, err := json.Marshal(warningPhrases)
	if err != nil { // a list of strings always marshals
		panic(err)
	}
	return strings.Replace(warningJS, "PHRASES", string(list), 1)
}

// WarningLine gives the warning as one line of plain text, for the summary
// that a scan prints at the terminal; "" if there is to be none. The random
// choice needs a web page's script, so outside a web page it is the usual
// words (the rule is in the options' help).
func WarningLine() string {
	switch warning {
	case WarningNone:
		return ""
	case WarningCustom:
		return warningText
	}
	return strings.ReplaceAll(warningPhrases[0], "**", "")
}

// writePlainWarning writes the warning of a text or Markdown report, once,
// above its title: Markdown as a quotation (the usual words keep their bold),
// text as a line. A report in a combined one has none, as the page of
// them has one. A web page has its own (writeWarning).
func writePlainWarning(text *document) {
	line := WarningLine()
	if text.html || text.combined || line == "" {
		return
	}
	if !text.markdown {
		fmt.Fprintf(text, "%s\n\n", line)
		return
	}
	if warning == WarningCustom {
		line = markdownEscape(line)
	} else {
		line = warningPhrases[0]
	}
	fmt.Fprintf(text, "> %s\n\n", line)
}

// writeWarning writes the warning to share a report with care, as a yellow
// box with an icon, above the report's title: the first thing a reader sees. A report in a card has none: the page it is
// on has one.
func writeWarning(text *document) {
	if text.combined || warning == WarningNone {
		return
	}
	random := ""
	if warning == WarningRandom {
		random = " data-random=\"yes\""
	}
	words := warningMarkup(warningPhrases[0])
	if warning == WarningCustom {
		words = htmlText(warningText)
	}
	fmt.Fprintf(text, "<div class=\"warning\"%s><span class=\"icon\" aria-hidden=\"true\">⚠</span> <span class=\"words\">%s</span></div>\n", random, words)
}

// howToReadReport explains the answers at the top of a host, server or
// client report. The readiness report has its own words (readiness.go).
const howToReadReport = howToReadKeyExchange + " " + howToReadCertificate + " \"Overall\" is the two together, under the " +
	"policy named above. Green means nothing more to do, amber and red that something needs changing, and grey that the scan could not tell. " +
	"The search box and the Show menu find rows, and the contents list jumps to a section."

// The parts of "how to read this report" that every kind of report shares.
const (
	howToReadKeyExchange = "\"Key exchange\" is how two computers agree their encryption keys. PQ means post-quantum: safe from a " +
		"future quantum computer. Traffic protected only by classical key exchange can be recorded today and decrypted later " +
		"(\"harvest now, decrypt later\"). \"PQ with fallback\" means that a client that prefers PQ gets it, and only others get " +
		"classical encryption. \"Classical preferred\" means that PQ is supported, but classical is chosen first, and \"Encryption " +
		"optional\" that connections with no encryption are accepted too."
	howToReadCertificate = "The certificate or host key proves who the other end is. A classical one could be forged once there is " +
		"a quantum computer, but does not put traffic recorded today at risk."
)

// writeHowToRead writes the folded explanation of how to read a report,
// under its details, if the report is not in a card.
func writeHowToRead(text *document, words string) {
	if text.combined {
		return
	}
	closeList(text)
	fmt.Fprintf(text, "<details class=\"facts\"><summary>How to read this report</summary>\n<p class=\"note\">%s</p>\n</details>\n", htmlText(words))
}
