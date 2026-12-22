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

// summarise works out the summary lines for a TLS report.
func summarise(report *tlsreport.Report) subject.Summary {
	return tlsanswer.Summarise(report)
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
func summariseHost(subjects subject.Set, r *hostreport.PQReadiness) subject.Summary {
	return hostanswer.Summarise(subjects, r)
}
