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
	"github.com/clavesight/clavesight/internal/data/report/judgement"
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

// AlgorithmColumns are the column names of a table of algorithms and their
// verdicts.
func AlgorithmColumns(d subject.Drawing) []string {
	return []string{"NAME", d.VerdictColumn()}
}
