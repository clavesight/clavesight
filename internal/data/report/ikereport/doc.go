// Package ikereport is what an IKE scan found: a server's report (Report)
// and a client's (ClientReport), and the table of IKE algorithms
// (table.go): each one's number, name and building blocks, best first.
//
// The ike package (internal/scan/protocols/ike) fills the reports in, and builds its offers from the
// table; the host scan names the key exchanges of VPN settings files with
// DescribeKeyExchange; the policy, the reports and the CBOM read the
// reports and the table, without depending on the scanner.
package ikereport
