// Package tlsreport is what a TLS scan found: a server's report (Report)
// and a client's (ClientReport), with the session features of each
// (sessionfeaturesreport.go), and the TLS tables (registry.go): the
// versions, cipher suites, groups and signature schemes, their numbers,
// names and building blocks, and their order best first; with lookups by
// name for settings files (lookup.go).
//
// The tlsscan package fills the reports in and builds its offers from the
// tables; the host scan looks up names it reads from settings; the policy,
// the reports and the CBOM read the reports and the tables, without
// depending on the scanner.
package tlsreport
