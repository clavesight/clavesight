package output

// This file works out the summary lines at the top of a TLS, SSH, IKE
// or host report, and of a client report (listening mode).
//
//   - "Harvest now, decrypt later" is about key exchange only: traffic an
//     attacker records today can be decrypted by a future quantum computer
//     unless the key exchange is post-quantum.
//   - "Certificate" (or "Host key") is what proves who the far end is. A
//     classical one does not affect harvest now, decrypt later: it can only
//     be attacked by a quantum computer that exists while the connection is
//     being made. So certificates come later in a migration.
//   - "Overall" is the two together.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/hostanswer"
	"github.com/clavesight/clavesight/internal/judge/tlsanswer"
	"github.com/clavesight/clavesight/internal/subject"
)

// overview holds the words for the summary lines.
// summarise works out the two summary lines for a TLS report.
func summarise(report *tlsreport.Report) overview {
	return asOverview(tlsanswer.Summarise(report))
}

func asOverview(s subject.Summary) overview {
	return overview{harvest: s.Harvest, certificate: s.Certificate, certificateLabel: s.CertificateLabel, status: s.Status}
}

// overview holds the words of subject.Summary, which see.
type overview struct {
	harvest          string // protected, partly protected, exposed or unknown
	certificate      string // "" where there are no certificates or keys
	certificateLabel string
	status           string // PQC safe, PQC capable or not yet
}

// A client report gets the same lines as a server's, from what the
// client offered. The server picks from that offer, so:
//
//   - "Harvest now, decrypt later" is protected when the client offers only
//     post-quantum key exchange, partly protected when it offers it along
//     with classical ones (a server that cannot do post-quantum still gets a
//     classical connection), exposed when it offers none.
//   - "Certificates accepted" says whether the client accepts post-quantum
//     certificates or host keys from the server.

// summariseHost gives the summary lines of a machine's report.
func summariseHost(subjects subject.Set, r *hostreport.PQReadiness) overview {
	return asOverview(hostanswer.Summarise(subjects, r))
}
