package layout

// The tables of an SSH report. A server's report (the ssh subject) and a
// client's (listening mode) list the same things in the same order, so
// both draw them with these.

import (
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// The column names of the SSH tables that have no verdict column.
var sshFeatureColumns = []string{"NAME", "MEANING"}

// SSHKeyExchange writes the table of key exchange methods, with their
// verdicts from v.
func SSHKeyExchange(d subject.Drawing, algorithms []sshreport.AlgorithmReport, v *judgement.Report) {
	rows := [][]string{}
	for _, kex := range algorithms {
		rows = append(rows, []string{kex.Name, kex.Type, kex.Description, d.VerdictCell(v.Of(sshreport.PartKeyExchange, kex.Name))})
	}
	d.NamedTable(2, []string{"NAME", "TYPE", "ALGORITHM", d.VerdictColumn()}, rows)
}

// SSHSymmetric writes the ENCRYPTION, INTEGRITY (MAC) and COMPRESSION
// sections. An algorithm offered in one direction only says so after its
// description.
func SSHSymmetric(d subject.Drawing, encryption, macs, compression []sshreport.AlgorithmReport, v *judgement.Report) {
	described := func(a sshreport.AlgorithmReport) string {
		if a.Direction != "" {
			return a.Description + " (" + a.Direction + ")"
		}
		return a.Description
	}

	d.Section("ENCRYPTION", "")
	rows := [][]string{}
	for _, a := range encryption {
		rows = append(rows, []string{a.Name, described(a), d.VerdictCell(v.Of(sshreport.PartEncryption, a.Name))})
	}
	d.NamedTable(2, []string{"NAME", "ALGORITHM", d.VerdictColumn()}, rows)

	d.Section("INTEGRITY (MAC)", "")
	rows = [][]string{}
	for _, a := range macs {
		rows = append(rows, []string{a.Name, described(a), d.VerdictCell(v.Of(sshreport.PartMAC, a.Name))})
	}
	d.NamedTable(2, []string{"NAME", "ALGORITHM", d.VerdictColumn()}, rows)

	d.Section("COMPRESSION", "")
	rows = [][]string{}
	for _, a := range compression {
		rows = append(rows, []string{a.Name, described(a)})
	}
	d.NamedTable(2, sshFeatureColumns, rows)
}

// SSHHostKeyAlgorithms writes the table of host key algorithms, with their
// verdicts from v.
func SSHHostKeyAlgorithms(d subject.Drawing, algorithms []sshreport.AlgorithmReport, v *judgement.Report) {
	rows := [][]string{}
	for _, algorithm := range algorithms {
		rows = append(rows, []string{algorithm.Name, algorithm.Description, d.VerdictCell(v.Of(sshreport.PartHostKeyAlgorithm, algorithm.Name))})
	}
	d.NamedTable(2, []string{"NAME", "ALGORITHM", d.VerdictColumn()}, rows)
}

// SSHFeatures writes the table of the protocol features the other side
// signalled in its key exchange list.
func SSHFeatures(d subject.Drawing, markers []sshreport.AlgorithmReport) {
	rows := [][]string{}
	for _, marker := range markers {
		rows = append(rows, []string{marker.Name, marker.Description})
	}
	d.NamedTable(2, sshFeatureColumns, rows)
}
