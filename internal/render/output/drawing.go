package output

import (
	"fmt"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// drawing is what a subject draws with (subject.Drawing). It is the report
// document with the layout helpers of this package, so a subject's section
// looks like every other and comes out as text, Markdown or HTML alike:
// the document decides, not the subject.
type drawing struct{ text *document }

var _ subject.Drawing = drawing{}

func (d drawing) Section(title, sentence string) {
	if sentence == "" {
		section(d.text, title) // the standard sentence for this title, if there is one
		return
	}
	heading(d.text, title)
	explain(d.text, sentence)
}
func (d drawing) Heading(title string)          { heading(d.text, title) }
func (d drawing) Banner(capitals, title string) { banner(d.text, capitals, title) }
func (d drawing) Subheading(title string)       { subheading(d.text, title) }
func (d drawing) Explain(sentence string)       { explain(d.text, sentence) }

func (d drawing) Table(indent int, rows [][]string) {
	table(d.text, indent, seeRows(d.text, rows))
}
func (d drawing) HeadedTable(indent int, rows [][]string) {
	headedTable(d.text, indent, seeRows(d.text, rows))
}
func (d drawing) NamedTable(indent int, names []string, rows [][]string) {
	namedTable(d.text, indent, names, seeRows(d.text, rows))
}

// seeRows fills in the cells that point at a row of another table
// (subject.SeeRow): with the row's reference on a web page, and with the
// table's name in the other formats, which have no references.
func seeRows(text *document, rows [][]string) [][]string {
	resolve := func(key string) string {
		if ref := text.rowRefs[key]; ref != "" && text.html {
			return ref
		}
		return "the Settings table above"
	}
	filled := make([][]string, len(rows))
	for i, row := range rows {
		filled[i] = make([]string, len(row))
		for j, cell := range row {
			filled[i][j] = subject.ResolveSeeRows(cell, resolve)
		}
	}
	return filled
}

// List is a titled list: a section of the report, or a part of the topic
// being drawn.
func (d drawing) List(title string, items []string) {
	if !d.text.topic.open() {
		writeList(d.text, title, "", items)
		return
	}
	if len(items) == 0 {
		return
	}
	subheading(d.text, title)
	for _, item := range items {
		bullet(d.text, item)
	}
}
func (d drawing) Line(indent int, text string)   { line(d.text, indent, text) }
func (d drawing) Gap()                           { fmt.Fprintln(d.text) }
func (d drawing) Label(indent int, text string)  { label(d.text, indent, text) }
func (d drawing) Note(text string)               { note(d.text, text) }
func (d drawing) NoteAt(indent int, text string) { noteAt(d.text, indent, text) }
func (d drawing) Bullet(text string)             { bullet(d.text, text) }

func (d drawing) Summary(s subject.Summary) {
	summaryLines(d.text, asOverview(s))
}
func (d drawing) Findings(v *judgement.Report, problems []string) {
	writeVerdictFindings(d.text, v, problems)
}
func (d drawing) Notes(notes []string, v *judgement.Report) {
	writeList(d.text, "NOTES", "", readableNotes(notesWith(notes, v)))
}
func (d drawing) Problems(problems []string) { writeList(d.text, "PROBLEMS", "", problems) }

func (d drawing) VerdictSuffix(v judgement.Verdict) string { return withVerdict(v) }
func (d drawing) VerdictCell(v judgement.Verdict) string   { return verdictText(v) }
func (d drawing) NotAssessed(reason string) string         { return notAssessed(reason) }
func (d drawing) RootVerdict(v judgement.Verdict) string {
	return rootVerdict(v.Classification, v.Reason)
}
func (d drawing) PolicyColumn(v judgement.Verdict, also []string) string {
	return policyColumn(v.Classification, v.Reason, also)
}
func (d drawing) ExtraReasonsCell(v judgement.Verdict) string {
	return classText(v.Classification, extraReasons(v.Reason))
}
func (d drawing) ExtraReasons(reason string) string { return extraReasons(reason) }
func (d drawing) ClassCell(classification, reasons string) string {
	return classText(classification, reasons)
}
func (d drawing) AnswerText(answer string) string { return answerText(answer) }

func (d drawing) YesNo(value bool) string         { return yesNo(value) }
func (d drawing) NoneIfEmpty(value string) string { return noneIfEmpty(value) }

func (d drawing) VerdictColumn() string { return verdictColumn }
