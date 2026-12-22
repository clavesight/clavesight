// Package tls is TLS as a subject (see package subject): the judging,
// summary, readiness answer, drawing and CBOM of a server's TLS report.
//
// Many protocols produce a TLS report: a plain TLS server, a STARTTLS
// service, QUIC, DTLS, OpenVPN, and VNC and SQL Server which wrap it in
// something of their own. Whichever it came from, the report is judged and
// drawn the same way, so this package has the pieces (JudgeReport,
// Summarise, Answer ...) for the subjects that carry TLS to call, as well as
// the Subject that stands for the report itself.
//
// The scan itself is in package tlsscan, which is an engine the carriers
// share (they differ in how they reach the handshake, not in what they ask
// of it).
package tls

import (
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
)

// Subject is the TLS report of a server as a subject. It holds nothing:
// every method works on the report it is given.
//
// Present is true for any server report that holds a TLS report. Judging
// covers all of them. VNC and SQL Server draw the TLS report inside their
// own sections (they are subject.Embedding), and then this subject's Draw
// and AddToCBOM are not called.
type Subject struct{}

var (
	_ subject.Server       = Subject{}
	_ subject.Ranked       = Subject{}
	_ subject.Certificated = Subject{}
)

func (Subject) Name() string { return Name }

func (Subject) Present(report *netreport.Server) bool { return report.TLS != nil }

// BestFirst is the order the findings are listed in.
func (Subject) BestFirst() []string { return BestFirst() }

// Judge classifies everything in the TLS report.
func (Subject) Judge(report *netreport.Server, c subject.Classifier, f subject.ServerFindings) {
	JudgeReport(report.TLS, c, f)
}

// Summary gives the two summary lines. A web server's lines cover the QUIC
// (HTTP/3) service it advertised as well, if that was scanned.
func (Subject) Summary(report *netreport.Server) subject.Summary {
	if report.QUICScan != nil && report.QUICScan.TLS != nil {
		if !tlsanswer.Answered(report.QUICScan.TLS) {
			// Nothing was learnt about it (UDP is often blocked, and some
			// want a host name), so what TLS answered stands.
			summary := tlsanswer.Summarise(report.Trust, report.TLS)
			summary.KeyExchange.Reason += "; its QUIC service could not be checked"
			return summary
		}
		return tlsanswer.WithQUIC(tlsanswer.Summarise(report.Trust, report.TLS), tlsanswer.Summarise(report.Trust, report.QUICScan.TLS))
	}
	return tlsanswer.Summarise(report.Trust, report.TLS)
}

// Readiness answers whether the server accepts a post-quantum key exchange.
func (Subject) Readiness(report *netreport.Server) subject.Answer {
	return tlsanswer.Answer(report.Trust, report.TLS)
}

// Certificates are those of the TLS report.
func (Subject) Certificates(report *netreport.Server) []tlsreport.CertificateReport {
	return report.TLS.Certificates
}

// Draw writes every section of the TLS report: the server name sent, the
// two summary lines, the findings, the detail sections, and the notes and
// problems.
func (Subject) Draw(report *netreport.Server, v *judgement.Report, _ subject.Verdicts, d subject.Drawing) {
	DrawReport(d, report.TLS, v, Subject{}.Summary(report))
}

// DrawReport writes every section of one TLS report: the server name
// sent, the two summary lines (given: a web server's also cover its QUIC
// service), the findings, the detail sections, and the notes and problems.
// It is shared by the subjects that draw a TLS report of their own (SQL
// Server draws two).
func DrawReport(d subject.Drawing, tls *tlsreport.Report, v *judgement.Report, summary subject.Summary) {
	layout.TLSIdentity(d, tls, nil)

	// The two summary lines, then the findings that matter most.
	d.Summary(summary)
	d.Findings(v, tls.Problems)

	layout.TLSDetails(d, tls, v)
	d.Notes(tls.Notes, v)
	d.Problems(tls.Problems)
}

// AddToCBOM adds the TLS report's components. VNC and SQL Server add their
// own, so this is not called for them.
func (Subject) AddToCBOM(report *netreport.Server, b subject.CBOM) {
	b.AddTLS(report.TLS, subject.TLSMode{})
	b.AddNotes(report.TLS.Notes, report.TLS.Problems)
}

// Incomplete is what the TLS scan could not cover.
func (Subject) Incomplete(report *netreport.Server) []string {
	if report.TLS == nil {
		return nil
	}
	return report.TLS.Incomplete
}
