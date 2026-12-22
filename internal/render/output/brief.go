package output

// The brief summary of a scan: the summary lines that head a full
// report, without the report. A scan that is only saved prints these, so
// its reader sees at once whether to look further.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Brief is the summary lines of one report, and what the report is about.
type Brief struct {
	Protocol string // what was found: "TLS", "SSH", or "this machine"
	Detail   string // more about it, shown in brackets: "after SMTP STARTTLS"; often ""
	Client   bool   // the report is on a client
	subject.Summary

	// NotTrusted says which algorithms the policy file does not trust, "" if
	// it trusts them all.
	NotTrusted string
}

// Service is what was found, for a list of briefs of one kind: "TLS (after
// SMTP STARTTLS)".
func (b Brief) Service() string { return withReason(b.Protocol, b.Detail) }

// Heading is Service for a brief on its own. A client's says that it is one,
// so that it cannot be taken for a server's: "TLS client (after SMTP
// STARTTLS)".
func (b Brief) Heading() string {
	if b.Client {
		return withReason(b.Protocol+" client", b.Detail)
	}
	return b.Service()
}

// BriefServer gives the summary lines of a server's report.
func BriefServer(subjects subject.Set, report *netreport.Server) Brief {
	return Brief{Protocol: report.Service, Summary: serverSummary(subjects, report), NotTrusted: notTrustedText(report.Trust)}
}

// BriefClient gives the summary lines of a client's report.
func BriefClient(subjects subject.Set, report *netreport.Client) Brief {
	protocol, detail := clientProtocol(report)
	return Brief{Protocol: protocol, Detail: detail, Client: true, Summary: clientSummary(subjects, report), NotTrusted: notTrustedText(report.Trust)}
}

// BriefHost gives the summary lines of a machine's report.
func BriefHost(subjects subject.Set, report *hostreport.Report) Brief {
	return Brief{Protocol: "this machine", Summary: summariseHost(subjects, report.PQReadiness), NotTrusted: notTrustedText(report.Trust)}
}
