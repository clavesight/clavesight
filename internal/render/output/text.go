// Package output turns a scan report into something to print.
//
// JSON output needs no code here: the report structures already describe
// their JSON form (see the report.go file in each scanner package). This
// package provides the human-readable text form, which is the default.
//
// The text is laid out as a series of sections, each with a heading and
// then either a table (lined up in columns) or a list of "label: value"
// lines. Everything in the report is shown; nothing is summarised away.
package output

import (
	"bytes"
	"fmt"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/mdtext"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// WriteText writes the report as plain text.
func WriteText(w io.Writer, report *netreport.Server) error {
	// Build the whole text first, then write it in one go. This keeps the
	// functions below simple: they never have to check for write errors.
	var text document
	writeReport(&text, report)
	return writeOut(w, &text)
}

// document is a report being built. Every writeXxx function below adds to
// one, and the layout helpers at the end of this file (heading, table and
// so on) decide how it looks: as plain text, or, when markdown or html is
// set, as Markdown (markdown.go) or a web page (html.go). Because it holds a bytes.Buffer, a document
// can also be written to directly with fmt.Fprintln, which is how the plain
// text lines that need no layout are added.
type document struct {
	bytes.Buffer
	markdown bool // draw Markdown (markdown.go)
	html     bool // draw a web page (html.go)

	// For a web page: whether a <ul> is open (bullets are grouped into one
	// list), and the title of the page, taken from the report's title.
	inList    bool
	pageTitle string

	// For a web page with a table of contents (the long host report):
	// contents asks for one, contentsAt is where it goes (just before the
	// first section, or -1 until that is written) and sections are the
	// section headings, in order, for its links. See html.go.
	contents   bool
	contentsAt int
	sections   []string

	// For Markdown: the link target of each section in sections, and how
	// often each link target has been used so far, as a repeated heading
	// gets "-1", "-2" and so on added (see markdown.go).
	anchors []string
	slugs   map[string]int

	// combined is set while the reports of a combined document are
	// written (combined.go): each is under a heading naming its server or
	// client, so its own title is left out.
	combined bool
}

// writeOut writes a finished report, with any control characters left in
// it replaced (see printable).
func writeOut(w io.Writer, text *document) error {
	if text.html {
		return writeHTMLPage(w, text)
	}
	out := text.String()
	if text.markdown && text.contents && text.contentsAt >= 0 && len(text.sections) > 1 {
		out = out[:text.contentsAt] + mdContents(text.sections, text.anchors) + out[text.contentsAt:]
	}
	if text.markdown {
		// The layout helpers each start and end with a blank line, so a
		// few places have two or three in a row. Markdown ignores the
		// extras, but the file reads better without them.
		for strings.Contains(out, "\n\n\n") {
			out = strings.ReplaceAll(out, "\n\n\n", "\n\n")
		}
	}
	_, err := io.WriteString(w, printable(out))
	return err
}

// writeReport writes one server's report. If an HTTPS redirect was
// followed, the report on the server it points to follows, under a
// banner (and so on, for a chain of redirects).
func writeReport(text *document, report *netreport.Server) {
	writeSummary(text, report)
	v := serverVerdicts(report)
	if report.StartTLS == netreport.StartTLSMSSQL {
		// SQL Server can have two TLS reports, one for each way of
		// starting TLS, so each gets a banner saying which it is.
		if report.TLS != nil {
			banner(text, "SQL SERVER, USUAL ENCRYPTION (TDS 7.x: TLS INSIDE TDS PACKETS)", "SQL Server, usual encryption (TDS 7.x: TLS inside TDS packets)")
			writeTLS(text, report.TLS, v.Of("tls"))
		}
		if report.TLSStrict != nil {
			banner(text, "SQL SERVER, STRICT ENCRYPTION (TDS 8.0: TLS FROM THE FIRST BYTE)", "SQL Server, strict encryption (TDS 8.0: TLS from the first byte)")
			writeTLS(text, report.TLSStrict, v.TLSStrict)
		}
	}
	if report.VNC != nil {
		writeVNC(text, report.VNC, v.VNC, report.TLS, v.Of("tls"))
	}
	// The protocols that are subjects draw themselves.
	for _, s := range list.Servers() {
		if s.Present(report) {
			s.Draw(report, v.Of(s.Name()), drawing{text})
		}
	}
	if report.HTTPS != nil {
		writeHTTPS(text, report.HTTPS)
	} else if report.HTTPSNote != "" {
		section(text, "HTTPS REQUEST")
		table(text, 2, [][]string{{"Not made:", report.HTTPSNote}})
	}
	if report.QUICScan != nil {
		quic := report.QUICScan.Target
		banner(text, fmt.Sprintf("QUIC (HTTP/3): %s UDP PORT %s", strings.ToUpper(quic.Host), quic.Port),
			fmt.Sprintf("QUIC (HTTP/3): %s UDP port %s", quic.Host, quic.Port))
		writeReport(text, report.QUICScan)
	}
	if report.RedirectScan != nil {
		next := report.RedirectScan.Target
		banner(text, fmt.Sprintf("REDIRECT TARGET: %s PORT %s", strings.ToUpper(next.Host), next.Port),
			fmt.Sprintf("Redirect target: %s port %s", next.Host, next.Port))
		writeReport(text, report.RedirectScan)
	}
}

// writeHTTPS writes the result of the web request made after a TLS scan,
// including where a redirect points and whether it was scanned.
func writeHTTPS(text *document, report *httpreport.Report) {
	section(text, "HTTPS REQUEST")
	rows := [][]string{
		{"Requested:", report.Requested},
		{"Answer:", noneIfEmpty(report.Status)},
	}
	if report.Location != "" {
		rows = append(rows, []string{"Redirects to:", report.Location})
		rows = append(rows, []string{"Found in:", httpreport.SourceText(report.LocationSource)})
	}
	if report.RedirectNote != "" {
		rows = append(rows, []string{"Redirect:", report.RedirectNote})
	}
	if report.HTTP3 != "" {
		advert := "advertised (" + report.HTTP3 + ")"
		if report.HTTP3Note != "" {
			advert += ": " + report.HTTP3Note
		}
		rows = append(rows, []string{"HTTP/3:", advert})
	}
	if report.Problem != "" {
		rows = append(rows, []string{"Problem:", report.Problem})
	}
	table(text, 2, rows)
}

// writeSummary writes the lines at the top: what was scanned, and when.
func writeSummary(text *document, report *netreport.Server) {
	title(text, "CLAVESIGHT REPORT")
	table(text, 0, [][]string{
		{"Target:", fmt.Sprintf("%s port %s (IP address %s)", report.Target.Host, report.Target.Port, report.Target.IPAddress)},
		{"Service:", report.Service},
		{"Detection:", report.ProtocolDetection},
		{"Scanned:", fmt.Sprintf("%s, took %.1f seconds", report.ScanStarted.Format("2006-01-02 15:04:05 MST"), report.ScanDurationSeconds)},
		{"Policy:", policyText(serverVerdicts(report).Policy)},
	})
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

// writeTLS writes every section of a TLS report, with the policy's
// verdicts on it (v).
func writeTLS(text *document, report *tlsreport.Report, v *judgement.Report) {
	writeTLSSummarised(text, report, v, summarise(report))
}

// writeTLSSummarised is writeTLS with the summary lines given: a web
// server's lines also cover the QUIC service it advertised.
func writeTLSSummarised(text *document, report *tlsreport.Report, v *judgement.Report, sum overview) {
	layout.TLSIdentity(drawing{text}, report, nil)

	// The two summary lines, then the findings that matter most.
	summaryLines(text, sum)
	writeVerdictFindings(text, v, report.Problems)

	layout.TLSDetails(drawing{text}, report, v)
	writeList(text, "NOTES", "", readableNotes(notesWith(report.Notes, v)))
	writeList(text, "PROBLEMS", "", report.Problems)
}

// schemeRows turns a list of signature schemes into table rows.
// isPostQuantumSignature says whether an algorithm's primitives include a
// post-quantum signature (ML-DSA or SLH-DSA).
func isPostQuantumSignature(primitives []string) bool {
	return subject.IsPostQuantumSignature(primitives)
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// VNC
// ---------------------------------------------------------------------------

// writeVNC writes a VNC server's report: one set of summary lines and
// findings covering its security types and its TLS (if it offers TLS),
// then the security types, then the TLS sections.
func writeVNC(text *document, report *vncreport.Report, v *judgement.Report, tls *tlsreport.Report, tlsVerdicts *judgement.Report) {
	layout.TLSIdentity(drawing{text}, tls, [][]string{{"VNC protocol version:", "RFB " + report.ProtocolVersion}})
	summaryLines(text, summariseVNC(report, tls))

	// The VNC and TLS findings, notes and problems together.
	v, tlsVerdicts = orNotJudged(v), orNotJudged(tlsVerdicts)
	compliant, nonCompliant, notCovered := v.Compliant, v.NonCompliant, v.NotCovered
	notes, problems := readableNotes(notesWith(report.Notes, v)), report.Problems
	if tls != nil {
		compliant = append(append([]string{}, compliant...), tlsVerdicts.Compliant...)
		nonCompliant = append(append([]string{}, nonCompliant...), tlsVerdicts.NonCompliant...)
		notCovered = append(append([]string{}, notCovered...), tlsVerdicts.NotCovered...)
		notes = append(append([]string{}, notes...), readableNotes(notesWith(tls.Notes, tlsVerdicts))...)
		problems = append(append([]string{}, problems...), tls.Problems...)
	}
	writeFindings(text, compliant, nonCompliant, notCovered, problems)

	section(text, "SECURITY TYPES")
	rows := [][]string{}
	for _, t := range report.SecurityTypes {
		size := ""
		if t.KeyBits > 0 {
			size = fmt.Sprintf("%d bits", t.KeyBits)
		}
		// VeNCrypt and its certificate subtypes (260 to 262) are judged by
		// the TLS scan; anything else without a verdict is not assessed.
		verdict := notAssessed("")
		if vncUsesScannedTLS(t) {
			verdict = "see the TLS sections below"
		}
		if judged := v.Of(vncreport.PartSecurityType, t.Name); judged.Classification != "" {
			verdict = verdictText(judged)
		}
		rows = append(rows, []string{t.Name, size, verdict})
	}
	namedTable(text, 2, []string{"NAME", "KEY SIZE", verdictColumn}, rows)

	if tls != nil {
		layout.TLSDetails(drawing{text}, tls, tlsVerdicts)
	}
	writeList(text, "NOTES", "", notes)
	writeList(text, "PROBLEMS", "", problems)
}

// algorithmColumns are the column names of a table of algorithms and their
// verdicts.
var algorithmColumns = []string{"NAME", verdictColumn}

// ---------------------------------------------------------------------------
// Security policy
// ---------------------------------------------------------------------------

// policyText describes the policy used, for the summary at the top.
func policyText(info *policyinfo.Info) string {
	if info == nil {
		return "(none)"
	}
	text := info.Name
	if info.Version != "" {
		text += ", version " + info.Version
	}
	return text + " (" + info.Source + ")"
}

// writeFindings writes the policy findings: everything compliant, then
// everything non-compliant, and anything the policy does not cover. These
// go near the top of each report because they are what most readers are
// looking for. The good news comes first (the user's choice, 2026-12-12).
//
// If the scan had problems, "none" may only mean "none found so far", so
// the reader is pointed at the problems.
func writeFindings(text *document, compliant []string, nonCompliant []string, notCovered []string, problems []string) {
	section(text, "COMPLIANT FINDINGS")
	switch {
	case len(compliant) == 0 && len(problems) > 0:
		note(text, "(none found, but the scan had problems: see PROBLEMS below)")
	case len(compliant) == 0:
		note(text, "(none)")
	}
	for _, finding := range compliant {
		findingBullet(text, compliantLevel(finding), finding)
	}

	section(text, "NON-COMPLIANT FINDINGS")
	switch {
	case len(nonCompliant) == 0 && len(problems) > 0:
		note(text, "(none found, but the scan had problems: see PROBLEMS below)")
	case len(nonCompliant) == 0:
		note(text, "(none)")
	}
	for _, finding := range nonCompliant {
		findingBullet(text, levelBad, finding)
	}
	// Gaps in the policy are only worth a section when there are some.
	writeList(text, "NOT COVERED BY POLICY", "", notCovered)
}

// readableNotes gives the notes a readable report shows: all of them but
// the explanation of "quantum-vulnerable" (policy.QuantumNote), which
// defines a word rather than saying anything about the scan. Readers of a
// post-quantum report know the word, the summary lines say what is at
// risk, and the README explains it; the JSON report keeps the note for
// programs reading the results (the user's choice, 2026-12-11).
func readableNotes(notes []string) []string {
	kept := []string{}
	for _, n := range notes {
		if n != policy.QuantumNote {
			kept = append(kept, n)
		}
	}
	return kept
}

// ---------------------------------------------------------------------------
// Layout helpers
// ---------------------------------------------------------------------------

// banner writes a heading for a whole part of the report, above the
// section headings. It is used for reports with more than one part (SQL
// Server's two ways of starting TLS). It is given twice: in capitals for
// plain text, which marks headings that way, and in sentence case for
// Markdown and the web page, which have headings of their own.
func banner(text *document, capitals, title string) {
	if text.html {
		htmlHeading(text, 1, title)
		return
	}
	if text.markdown {
		mdHeading(text, 1, title)
		return
	}
	title = capitals
	fmt.Fprintln(text)
	fmt.Fprintln(text, strings.Repeat("#", len(title)+4))
	fmt.Fprintln(text, "# "+title+" #")
	fmt.Fprintln(text, strings.Repeat("#", len(title)+4))
}

// heading starts a new section.
func heading(text *document, title string) {
	if text.html {
		htmlHeading(text, 2, title)
		return
	}
	if text.markdown {
		mdHeading(text, 2, title)
		return
	}
	fmt.Fprintln(text)
	fmt.Fprintln(text, title)
	fmt.Fprintln(text, strings.Repeat("-", len(title)))
}

// subheading starts a part of a section.
func subheading(text *document, title string) {
	if text.html {
		htmlHeading(text, 3, title)
		return
	}
	if text.markdown {
		mdHeading(text, 3, title)
		return
	}
	fmt.Fprintf(text, "  %s\n", title)
}

// table writes rows lined up in columns, each line indented by the given
// number of spaces. An empty table is shown as "(none found)".
func table(text *document, indent int, rows [][]string) {
	if text.html {
		htmlTable(text, rows, false)
		return
	}
	if text.markdown {
		mdTable(text, rows, false)
		return
	}
	padding := strings.Repeat(" ", indent)
	if len(rows) == 0 {
		fmt.Fprintf(text, "%s(none found)\n", padding)
		return
	}

	// tabwriter lines up columns separated by tab characters. The
	// numbers say: no minimum width, tab width 0, at least 2 spaces
	// between columns, pad with spaces.
	columns := tabwriter.NewWriter(text, 0, 0, 2, ' ', 0)
	for _, row := range rows {
		cells := []string{}
		for _, cell := range row {
			cells = append(cells, oneLine(plainVerdicts(cell)))
		}
		fmt.Fprintf(columns, "%s%s\n", padding, strings.Join(cells, "\t"))
	}
	columns.Flush()
}

// headedTable is table for rows whose first row is a heading line (the
// column names). Plain text shows it like any other row; Markdown makes it
// the heading row of the table.
func headedTable(text *document, indent int, rows [][]string) {
	if text.html {
		htmlTable(text, rows, true)
		return
	}
	if text.markdown {
		mdTable(text, rows, true)
		return
	}
	table(text, indent, rows)
}

// namedTable is headedTable for rows with column names given apart from
// them: the names go over the rows, or "(none found)" is shown alone if
// there are no rows. Every table of several columns has names, so a
// reader never has to guess what a column holds (and Markdown, which
// needs a heading row, never gets an empty one).
func namedTable(text *document, indent int, names []string, rows [][]string) {
	if len(rows) == 0 {
		table(text, indent, nil)
		return
	}
	headedTable(text, indent, append([][]string{names}, rows...))
}

// verdictColumn is the name of the column that holds the policy's verdict
// in every table.
const verdictColumn = "COMPLIANCE"

// title writes the title at the top of a report.
func title(text *document, words string) {
	if text.combined {
		return
	}
	if text.html {
		capitalised := strings.ToUpper(words[:1]) + strings.ToLower(words[1:])
		if text.pageTitle == "" {
			text.pageTitle = capitalised
		}
		htmlHeading(text, 1, capitalised)
		return
	}
	if text.markdown {
		capitalised := strings.ToUpper(words[:1]) + strings.ToLower(words[1:])
		mdAnchor(text, capitalised) // counted, so a section of the same name gets "-1"
		fmt.Fprintln(text, "# "+mdtext.Escape(capitalised))
		return
	}
	fmt.Fprintln(text, words)
	fmt.Fprintln(text, strings.Repeat("=", len(words)))
}

// explain writes the short sentence under a section's heading that says
// what the section is about, for a reader new to the subject.
func explain(text *document, sentence string) {
	if text.markdown {
		// A blank line after it too, so a list that follows starts on
		// its own, as after a heading.
		fmt.Fprintf(text, "\n%s\n\n", mdtext.Escape(sentence))
		return
	}
	note(text, sentence)
}

func note(text *document, line string) {
	noteAt(text, 2, line)
}

// noteAt is note indented like the table it explains, in plain text. On
// the web page a note is grey: grey text explains the report (what a
// section covers, what a column means), black text is what was found.
func noteAt(text *document, indent int, line string) {
	if text.html {
		htmlParagraph(text, "note", line)
		return
	}
	if text.markdown {
		fmt.Fprintf(text, "\n%s\n", mdtext.Escape(line))
		return
	}
	fmt.Fprintln(text, strings.Repeat(" ", indent)+line)
}

// label writes a line that introduces the table or list below it, indented
// by the given number of spaces in plain text.
func label(text *document, indent int, line string) {
	if text.html {
		htmlParagraph(text, "label", line)
		return
	}
	if text.markdown {
		fmt.Fprintf(text, "\n**%s**\n", mdtext.Escape(line))
		return
	}
	fmt.Fprintln(text, strings.Repeat(" ", indent)+line)
}

// line writes one line of ordinary text, indented by the given number of
// spaces in plain text. In Markdown each line is a paragraph of its own.
func line(text *document, indent int, words string) {
	if text.html {
		htmlParagraph(text, "", words)
		return
	}
	if text.markdown {
		fmt.Fprintf(text, "\n%s\n", markdownVerdicts(words))
		return
	}
	fmt.Fprintln(text, strings.Repeat(" ", indent)+words)
}

// bullet writes one bullet point of a list.
func bullet(text *document, line string) {
	bulletAt(text, 2, line)
}

// bulletAt is bullet indented by the given number of spaces in plain text,
// for a list under a subheading.
func bulletAt(text *document, indent int, line string) {
	if text.html {
		htmlBullet(text, line)
		return
	}
	if text.markdown {
		fmt.Fprintln(text, "- "+markdownVerdicts(line))
		return
	}
	fmt.Fprintf(text, "%s* %s\n", strings.Repeat(" ", indent), oneLine(plainVerdicts(line)))
}

// findingBullet writes one line of the findings lists, showing its level
// (levelGood, levelFair or levelBad) as the host report's tables do:
//
//   - plain text: an ordinary bullet, as in every other list;
//   - Markdown: the level's symbol at the start of the line, so the list
//     can be read at a glance ("✅ Key exchange: ...");
//   - a web page: the bullet point in the level's colour, and in a
//     compliant line the word "recommended" or "acceptable" too.
//
// The colour is never the only sign: the section's heading says which
// list it is, and a compliant line ends with its verdict in words.
func findingBullet(text *document, level, line string) {
	switch {
	case text.html:
		htmlFindingBullet(text, level, markFindingVerdict(level, line))
	case text.markdown:
		fmt.Fprintln(text, "- "+markdownSymbols[level]+" "+markdownVerdicts(line))
	default:
		bullet(text, line)
	}
}

// compliantLevel is the level of a line of the compliant findings, which
// ends with its verdict in brackets: "(recommended)", or "(acceptable;
// reason)" (see policy's compliantLines).
func compliantLevel(line string) string {
	if verdictAt(line, policy.Acceptable) >= 0 {
		return levelFair
	}
	return levelGood
}

// verdictAt is where a findings line's verdict word starts, or -1 if the
// line has none: the word opens the last brackets, alone or before a
// reason. Names can have brackets of their own ("secp256r1 (P-256)"), so
// only one that opens with the verdict counts.
func verdictAt(line, word string) int {
	for _, form := range []string{" (" + word + ")", " (" + word + "; "} {
		if at := strings.LastIndex(line, form); at >= 0 {
			return at + len(" (")
		}
	}
	return -1
}

// markFindingVerdict marks the verdict word of a compliant findings line,
// so the web page colours it as it colours the tables. A non-compliant
// line has no verdict word (its reason follows the names), so it is left
// as it is.
func markFindingVerdict(level, line string) string {
	word := map[string]string{levelGood: policy.Recommended, levelFair: policy.Acceptable}[level]
	at := -1
	if word != "" {
		at = verdictAt(line, word)
	}
	if at < 0 {
		return line
	}
	return line[:at] + markVerdict(level, word) + line[at+len(word):]
}

// printable replaces control characters with spaces, keeping line breaks.
// Names, banners and certificate fields come from the machines scanned
// (in listening mode, from anyone who connects). Left in, control codes
// could make the terminal change its title, clear the screen or write
// over lines of the report. It also removes any verdict marks left over
// (verdict.go).
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0xE000 && r <= 0xE002 {
			return -1 // a verdict mark (verdictStart, verdictSplit, verdictEnd)
		}
		if r != '\n' && (r < ' ' || (r >= 0x7f && r < 0xa0)) {
			return ' '
		}
		return r
	}, text)
}

// oneLine is printable for one value in a table or list: line breaks are
// replaced too, so a value can neither start a line of its own nor break
// the columns.
func oneLine(text string) string {
	return printable(strings.ReplaceAll(text, "\n", " "))
}

// writeList writes a section of bullet points, with a sentence under the
// heading saying what the section covers: the one given, or else the
// section's usual one (sectionSentences), if it has one. An
// empty list is left out, except PROBLEMS, which says "(none)": that the
// scan had no problems is worth saying.
func writeList(text *document, title, sentence string, items []string) {
	if len(items) == 0 && title != "PROBLEMS" {
		return
	}
	heading(text, title)
	if sentence == "" {
		sentence = sectionSentence(title)
	}
	if sentence != "" {
		explain(text, sentence)
	}
	if len(items) == 0 {
		note(text, "(none)")
	}
	for _, item := range items {
		bullet(text, item)
	}
}

// keyText describes a public key in a few words, the same way as the
// policy's findings: "RSA 2048 bits", "ECDSA P-256", "Ed25519".
func keyText(algorithm string, bits int, curve string) string {
	return certinfo.KeyText(algorithm, bits, curve)
}

// yesNo turns true/false into "yes"/"no".
func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

// sentence makes a short explanation into a sentence for a note: a capital
// first letter and a full stop.
func sentence(words string) string {
	if words == "" {
		return ""
	}
	words = strings.ToUpper(words[:1]) + words[1:]
	if !strings.HasSuffix(words, ".") {
		words += "."
	}
	return words
}

// noneIfEmpty shows "(none)" instead of a blank. The rule for every report:
// "(none)" is an empty value (Package: (none)), and also an empty
// NON-COMPLIANT FINDINGS or PROBLEMS section; "(none found)" is a table,
// list or section where the scan looked and found nothing (table writes it
// itself).
func noneIfEmpty(value string) string {
	if value == "" {
		return "(none)"
	}
	return value
}

// formatDate shows a date as year-month-day.
func formatDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}
