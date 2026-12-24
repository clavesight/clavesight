// Package sshreport is what an SSH scan found: a server's report (Report)
// and a client's (ClientReport), and the tables of SSH algorithms: what each
// key exchange, host key algorithm, cipher, MAC and compression method is
// called, its building blocks (registry.go, symmetrictable.go,
// lookuptable.go), and the order from best to worst (order.go).
//
// The ssh package (internal/scan/protocols/ssh) fills the reports in from what a server or client
// sends; the host scan looks up names it reads from configuration files;
// the policy, the reports and the CBOM read the reports and the tables,
// without depending on the scanner.
package sshreport
