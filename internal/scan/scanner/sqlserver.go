package scanner

// This file scans a SQL Server, which can start TLS two ways: the usual
// TLS scan is run once for each, and both results are kept.

import (
	"net"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/protocols/starttls"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
)

// scanSQLServer scans a SQL Server both ways it can start TLS:
//
//   - TDS 7.x, the usual way: the client and server first exchange
//     PRELOGIN messages, and then the TLS handshake travels inside SQL
//     Server's own packets (see protocols/starttls/mssql.go). This way only reaches
//     TLS 1.2, even on servers that allow TLS 1.3.
//   - TDS 8.0, "strict" encryption (SQL Server 2022 and later): TLS starts
//     at the very first byte, exactly like HTTPS, and TLS 1.3 is possible.
//     SQL Server 2022 on Linux does not offer this; SQL Server 2025 does.
//
// A server may accept either way, or both (and one set to "force strict
// encryption" accepts only TDS 8.0), and the two can reach different TLS
// versions and algorithms. So each way gets its own full scan: TDS 7.x
// goes in report.TLS and TDS 8.0 in report.MSSQLStrict.
//
// If the server refuses one way completely, that report is left out and
// the other report gets a note saying so. If it refuses both, the TDS 7.x
// report is kept, so its problems explain what went wrong.
//
// template holds the settings shared by both scans (address, names and
// timeout).
func scanSQLServer(report *netreport.Server, template *tlsscan.Scanner, pol *policy.Policy) {
	// TDS 7.x: TLS inside SQL Server's packets.
	tds7 := *template
	tds7.Prepare = func(conn net.Conn) (net.Conn, error) {
		return starttls.Negotiate(conn, starttls.MSSQL, "")
	}
	tds7Report := tds7.Scan()

	// TDS 8.0: plain TLS from the first byte, so nothing to prepare.
	strict := *template
	strict.Prepare = nil
	strictReport := strict.Scan()

	tds7Works := acceptedAnyVersion(tds7Report)
	strictWorks := acceptedAnyVersion(strictReport)

	switch {
	case tds7Works && strictWorks:
		report.TLS = tds7Report
		report.MSSQLStrict = strictReport
		report.Service = "SQL Server (TLS inside TDS 7.x, and strict TDS 8.0)"
	case tds7Works:
		report.TLS = tds7Report
		report.Service = "SQL Server (TLS inside TDS 7.x)"
		tds7Report.Notes = append(tds7Report.Notes,
			"Strict encryption (TDS 8.0, where TLS starts at the first byte) was also tried, "+
				"but the server did not accept a TLS handshake that way"+firstProblem(strictReport)+".")
	case strictWorks:
		report.MSSQLStrict = strictReport
		report.Service = "SQL Server (strict TDS 8.0 only)"
		strictReport.Notes = append(strictReport.Notes,
			"The usual way (TDS 7.x, with TLS inside SQL Server's packets) was also tried, "+
				"but the server did not accept it"+firstProblem(tds7Report)+". "+
				"The server is probably set to force strict encryption.")
	default:
		report.TLS = tds7Report
		tds7Report.Notes = append(tds7Report.Notes,
			"Strict encryption (TDS 8.0, where TLS starts at the first byte) was also tried, "+
				"and the server did not accept that either.")
	}
}

// firstProblem returns the first useful problem in a report as
// " (problem)", or "" if there is none, to explain a refusal in a note.
// The general "did not accept any TLS handshake ... choose --protocol"
// problem is skipped: the note already says that, and the advice does not
// apply here.
func firstProblem(report *tlsreport.Report) string {
	for _, problem := range report.Problems {
		if strings.HasPrefix(problem, "the server did not accept any TLS handshake") {
			continue
		}
		return " (" + problem + ")"
	}
	return ""
}
