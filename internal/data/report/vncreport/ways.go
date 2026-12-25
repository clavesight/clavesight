package vncreport

// This file says which of a server's security types lead to the TLS that the scan
// examined. The scanner asks, to know whether a second handshake is needed, and so
// does the judging, to say whether there is another way in.

// UsesScannedTLS says whether a VNC security type is protected by the TLS
// the scan examined: VeNCrypt itself (a wrapper around its subtypes) and
// its subtypes with a certificate (260 to 262). The VeNCrypt markers 116
// and 117 of UltraVNC are not ways in at all.
func UsesScannedTLS(t TypeReport) bool {
	return (!t.Subtype && t.ID == 19) || (t.Subtype && t.ID >= 260 && t.ID <= 262)
}

// RefusedProblem starts the problem that says the server turned the scan away.
const RefusedProblem = "the VNC server refused the connection"

// SubtypesProblem starts the problem recorded when a server has VeNCrypt but
// its subtypes could not be listed. The judging looks for it: what the server
// offers is then not known.
const SubtypesProblem = "could not list the VeNCrypt subtypes"

// OtherWays gives the security types that are a way in without the TLS the
// scan examined. The summary and the readiness answer both use it, so they
// cannot disagree.
func OtherWays(types []TypeReport) []TypeReport {
	others := []TypeReport{}
	for _, t := range types {
		marker := !t.Subtype && (t.ID == 116 || t.ID == 117)
		if !UsesScannedTLS(t) && !marker {
			others = append(others, t)
		}
	}
	return others
}
