package output

// The brief summary of a scan: the two summary lines that head a full
// report, without the report. A scan that is only saved prints these, so
// its reader sees at once whether to look further.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Brief is the two summary lines of one report, as plain words with the
// reason in brackets ("exposed (no post-quantum key exchange)").
type Brief struct {
	Service string // what was found: "TLS", "SSH", a client's protocol, or "this machine"
	Harvest string // the "Harvest now, decrypt later" line
	Status  string // the "Post-quantum status" line
}

// BriefServer gives the summary lines of a server's report.
func BriefServer(subjects subject.Set, report *netreport.Server) Brief {
	sum := serverSummary(subjects, report)
	return Brief{Service: report.Service, Harvest: sum.harvest, Status: sum.status}
}

// BriefClient gives the summary lines of a client's report.
func BriefClient(subjects subject.Set, report *netreport.Client) Brief {
	sum := clientSummary(subjects, report)
	return Brief{Service: clientProtocolText(report), Harvest: sum.harvest, Status: sum.status}
}

// BriefHost gives the summary lines of a machine's report.
func BriefHost(subjects subject.Set, report *hostreport.Report) Brief {
	sum := summariseHost(subjects, report.PQReadiness)
	return Brief{Service: "this machine", Harvest: sum.harvest, Status: sum.status}
}
