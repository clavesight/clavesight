// Package mssql is SQL Server as a subject (see package subject): the two
// TLS reports a SQL Server gives, one for each way it can start TLS.
//
// SQL Server is TLS with a wrapper of its own, so the report is a TLS one
// (report.TLS) and the TLS subject judges it as it does any other. What is
// SQL Server's own is the second report, report.MSSQLStrict, and the way the
// two are shown together: each under a banner saying which way of starting
// TLS it is. So this subject judges and draws both, and the TLS subject
// steps aside for the drawing (see subject.Embedding).
//
// The scan is in package scanner (scanSQLServer): it is the TLS scan run
// twice, and not a protocol of its own.
package mssql

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/tls"
)

// Name is the subject's name: the key of its verdicts in the JSON, and of the
// report they are about, the second TLS report (TDS 8.0, "strict"
// encryption). The first report's verdicts are the TLS subject's own, under
// "tls".
const Name = "mssql_strict"

// Subject is SQL Server as a subject. It holds nothing: every method works
// on the report it is given.
type Subject struct{}

var (
	_ subject.Server       = Subject{}
	_ subject.Ranked       = Subject{}
	_ subject.Conditional  = Subject{}
	_ subject.Embedding    = Subject{}
	_ subject.Certificated = Subject{}
)

func (Subject) Name() string { return Name }

// Present is true for a SQL Server, which has a TLS report or two.
func (Subject) Present(report *netreport.Server) bool {
	return report.StartTLS == netreport.StartTLSMSSQL
}

// Embeds: both TLS reports are drawn and added to the CBOM by this subject.
func (Subject) Embeds() []string { return []string{tls.Name} }

// Certificates are those of the second TLS report; the first is the TLS
// subject's.
func (Subject) Certificates(report *netreport.Server) []tlsreport.CertificateReport {
	if report.MSSQLStrict == nil {
		return nil
	}
	return report.MSSQLStrict.Certificates
}

// Judges: only the second report is this subject's to judge.
func (Subject) Judges(report *netreport.Server) bool { return report.MSSQLStrict != nil }

// BestFirst is the order the TLS findings are listed in.
func (Subject) BestFirst() []string { return tls.BestFirst() }

// Judge judges the second TLS report (the first is the TLS subject's).
func (Subject) Judge(report *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	tls.JudgeReport(report.MSSQLStrict, c, f)
}

// Summary gives the lines of the usual way of starting TLS if the server
// has it, and else those of the strict one.
func (Subject) Summary(report *netreport.Server) subject.Summary {
	if report.TLS == nil {
		return tlsanswer.Summarise(report.Trust, report.MSSQLStrict)
	}
	return tls.Subject{}.Summary(report)
}

// Readiness answers for a SQL Server. It answers in two ways, which can
// differ: ready only if both are, partly if one is.
func (Subject) Readiness(report *netreport.Server) subject.Answer {
	switch {
	case report.TLS != nil && report.MSSQLStrict != nil:
		first, second := tlsanswer.Answer(report.Trust, report.TLS), tlsanswer.Answer(report.Trust, report.MSSQLStrict)
		answer := first.Answer
		if first.Answer != second.Answer {
			answer = hostreport.ReadyPartly
			if first.Answer != hostreport.ReadyYes && second.Answer != hostreport.ReadyYes {
				answer = hostreport.ReadyNo
			}
		}
		return subject.Answer{Answer: answer, Reasons: []string{"TDS 7 mode: " + first.Why, "TDS 8 strict mode: " + second.Why}}
	case report.MSSQLStrict != nil:
		return tlsanswer.Answer(report.Trust, report.MSSQLStrict)
	}
	return tls.Subject{}.Readiness(report)
}

// Draw writes the report of each way of starting TLS the server accepted,
// each under a banner saying which it is, with its own summary lines.
// usual is the TLS subject's verdicts on the first report.
func (Subject) Draw(report *netreport.Server, v *judgement.Report, all subject.Verdicts, d subject.Drawing) {
	if report.TLS != nil {
		d.Banner("SQL SERVER, USUAL ENCRYPTION (TDS 7.x: TLS INSIDE TDS PACKETS)", "SQL Server, usual encryption (TDS 7.x: TLS inside TDS packets)")
		tls.DrawReport(d, report.TLS, all.Of(tls.Name), tlsanswer.Summarise(report.Trust, report.TLS))
	}
	if report.MSSQLStrict != nil {
		d.Banner("SQL SERVER, STRICT ENCRYPTION (TDS 8.0: TLS FROM THE FIRST BYTE)", "SQL Server, strict encryption (TDS 8.0: TLS from the first byte)")
		tls.DrawReport(d, report.MSSQLStrict, v, tlsanswer.Summarise(report.Trust, report.MSSQLStrict))
	}
}

// The two ways of starting TLS, as the CBOM tells them apart: the part of
// the reference and the label in names and findings.
var (
	usual  = subject.TLSMode{RefPart: "mssql-tds7", Label: "SQL Server TDS 7.x"}
	strict = subject.TLSMode{RefPart: "mssql-tds8-strict", Label: "SQL Server strict TDS 8.0"}
)

// AddToCBOM adds each TLS report with its own components, and its
// findings labelled; the algorithms and certificates they share are added
// only once.
func (Subject) AddToCBOM(report *netreport.Server, b subject.CBOM) {
	if report.TLS != nil {
		b.AddTLS(report.TLS, usual)
		b.AddNotes(labelled(usual.Label, report.TLS.Notes), labelled(usual.Label, report.TLS.Problems))
	}
	if report.MSSQLStrict != nil {
		b.AddTLS(report.MSSQLStrict, strict)
		b.AddNotes(labelled(strict.Label, report.MSSQLStrict.Notes), labelled(strict.Label, report.MSSQLStrict.Problems))
	}
}

// labelled puts a label before each item.
func labelled(label string, items []string) []string {
	result := []string{}
	for _, item := range items {
		result = append(result, label+": "+item)
	}
	return result
}

// Incomplete is what the strict (TDS 8.0) scan; TDS 7.x is in the TLS report could not cover.
func (Subject) Incomplete(report *netreport.Server) []string {
	if report.MSSQLStrict == nil {
		return nil
	}
	return report.MSSQLStrict.Incomplete
}
