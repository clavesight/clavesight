package output

// This file works out the summary lines at the top of a TLS, SSH, IKE
// or host report, and of a client report (listening mode).
//
//   - "Key exchange" says whether a client that prefers post-quantum gets it.
//     Traffic an attacker records today can be decrypted by a future quantum
//     computer unless it is ("harvest now, decrypt later").
//   - "Certificate" (or "Host key") is what proves who the far end is. A
//     classical one does not affect traffic recorded today: it can only be
//     attacked by a quantum computer that exists while the connection is
//     being made. So certificates come later in a migration.
//   - "PQ readiness" is the two together, under the policy, which decides whether a
//     classical certificate will do for now.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/hostanswer"
	"github.com/clavesight/clavesight/internal/subject"
)

// A client report gets the same lines as a server's, from what the
// client offered. The server picks from that offer, so:
//
//   - "Key exchange" is "PQ only" when the client offers nothing classical,
//     "PQ with fallback" when it asks for post-quantum first, "Classical
//     preferred" when it asks for classical first, and "No PQ" when it offers
//     no other.
//   - "Certificates accepted" says whether the client accepts post-quantum
//     certificates or host keys from the server.

// summariseHost gives the summary lines of a machine's report.
func summariseHost(subjects subject.Set, report *hostreport.Report) subject.Summary {
	return hostanswer.Summarise(subjects, report.Trust, report.PQReadiness)
}
