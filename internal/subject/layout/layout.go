// Package layout holds the pieces of a report that are built from
// subject.Drawing and shared by the subjects: a table of algorithms with
// their verdicts, say. Each is written once here, on top of the Drawing's
// small set of methods, so a subject asks for it and never copies another
// subject's layout, and Drawing itself does not grow for each one (see
// the rule in its documentation).
//
// A function belongs here when two or more subjects draw the same thing.
// It must use only Drawing: anything that has to know the output format
// is a Drawing method instead.
package layout

import (
	"unicode"
	"unicode/utf8"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// AlgorithmRows gives the rows of an algorithm table: each algorithm's
// name, with suffix after it ("(key exchange)"), and its verdict as
// judged in the given part of v. They are the rows for
// d.NamedTable(indent, AlgorithmColumns(d), rows).
func AlgorithmRows(d subject.Drawing, names []string, suffix string, v *judgement.Report, part string) [][]string {
	rows := [][]string{}
	for _, name := range names {
		rows = append(rows, []string{name + " " + suffix, d.VerdictCell(v.Of(part, name))})
	}
	return rows
}

// typeCell is a key exchange's type as its cell in a TYPE column: the
// report's words (which the JSON keeps as they are), starting with a capital.
func typeCell(kind string) string {
	first, size := utf8.DecodeRuneInString(kind)
	if size == 0 {
		return kind
	}
	return string(unicode.ToUpper(first)) + kind[size:]
}

// KeyExchangeColumns are the column names of every table of key exchanges
// that says what kind each is: the name, its kind, then the column that only
// this protocol has (TLS has a number for each, SSH a description), and the
// verdict. TLS and SSH reports use the same ones, in the same order, so that one
// reads like the other.
func KeyExchangeColumns(d subject.Drawing, own string) []string {
	return []string{"NAME", "TYPE", own, d.VerdictColumn()}
}

// GroupTable writes a table of TLS key exchange groups or curves, with their
// verdicts from v, judged in the given part.
func GroupTable(d subject.Drawing, groups []tlsreport.GroupReport, v *judgement.Report, part string) {
	rows := [][]string{}
	for _, group := range groups {
		rows = append(rows, []string{group.Name, typeCell(group.Type), group.ID, d.VerdictCell(v.Of(part, group.Name))})
	}
	d.NamedTable(4, KeyExchangeColumns(d, "ID"), rows)
}

// AlgorithmColumns are the column names of a table of algorithms and their
// verdicts.
func AlgorithmColumns(d subject.Drawing) []string {
	return []string{"NAME", d.VerdictColumn()}
}
