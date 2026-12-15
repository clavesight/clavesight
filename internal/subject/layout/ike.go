package layout

import (
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// IKEAlgorithmRows turns IKE algorithms into the rows of a table of names
// and verdicts (see AlgorithmColumns), with their verdicts as judged in the
// given part of v. A server's report and a client's both use it.
func IKEAlgorithmRows(d subject.Drawing, algorithms []ikereport.AlgorithmReport, v *judgement.Report, part string) [][]string {
	rows := [][]string{}
	for _, a := range algorithms {
		rows = append(rows, []string{a.Name, d.VerdictCell(v.Of(part, a.Name))})
	}
	return rows
}

// IKEAlgorithmSection writes a section heading and a table of IKE
// algorithms with their verdicts, judged in the given part.
func IKEAlgorithmSection(d subject.Drawing, title string, algorithms []ikereport.AlgorithmReport, v *judgement.Report, part string) {
	d.Section(title, "")
	d.NamedTable(2, AlgorithmColumns(d), IKEAlgorithmRows(d, algorithms, v, part))
}
