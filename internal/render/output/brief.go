package output

// The brief summary of a scan: the summary lines that head a full
// report, without the report. A scan that is only saved prints these, so
// its reader sees at once whether to look further.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Brief is the summary lines of one report, as plain words with any reason
// in brackets ("exposed (no post-quantum key exchange)").
type Brief struct {
	Service string // what was found: "TLS", "SSH", a client's protocol, or "this machine"
	Harvest string // the "Harvest now, decrypt later" line
	// Certificate is the line about certificates or host keys, named
	// CertificateLabel; "" where there are none, and the line is left out.
	Certificate      string
	CertificateLabel string
	Status           string // the "Overall" line
}

func brief(service string, sum overview) Brief {
	return Brief{Service: service, Harvest: sum.harvest, Certificate: sum.certificate,
		CertificateLabel: sum.certificateLabel, Status: sum.status}
}

// BriefServer gives the summary lines of a server's report.
func BriefServer(subjects subject.Set, report *netreport.Server) Brief {
	return brief(report.Service, serverSummary(subjects, report))
}

// BriefClient gives the summary lines of a client's report.
func BriefClient(subjects subject.Set, report *netreport.Client) Brief {
	return brief(clientProtocolText(report), clientSummary(subjects, report))
}

// BriefHost gives the summary lines of a machine's report.
func BriefHost(subjects subject.Set, report *hostreport.Report) Brief {
	return brief("this machine", summariseHost(subjects, report.PQReadiness))
}
