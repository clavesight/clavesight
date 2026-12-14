// Package netreport is the report on one server (Server) or one client seen
// in listening mode (Client): where it was, what was detected, and the
// protocol's own report (from tlsreport, sshreport, ikereport and the rest).
//
// The scanner and listener packages fill these in; the policy, the reports,
// the CBOM, the readiness report and the results file read them, without
// depending on the code that talks to the network.
package netreport
