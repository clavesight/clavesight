package output

// This file writes several reports as one web page or one Markdown
// document: the servers of a targets list (clavesight --targets), or the
// clients seen in listening mode (clavesight listen --count 5). It is
// only used for --format html and markdown; the text report just prints one
// report after another, and JSON has one document per report.
//
// The document starts with a title and an overview table: one row per
// server or client, with its summary lines (harvest now, decrypt later;
// certificate or host key; overall). On the web page each row links down to
// that report. Then come the full reports, one after another, each under
// a heading that names its server or client. A scan that failed has a
// row in the table, saying why, and no report.

import (
	"fmt"
	"html"
	"io"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Part is one server or client in a combined report. Server or Client
// holds its report; if both are nil the scan failed, and Name and Failure
// say which target it was and what went wrong.
type Part struct {
	Server  *netreport.Server
	Client  *netreport.Client
	Name    string // only for a failed scan, for example "example.com port 443"
	Failure string // only for a failed scan: the error
}

// WriteCombinedHTML writes several reports as one web page.
func WriteCombinedHTML(subjects subject.Set, w io.Writer, parts []Part) error {
	text := document{subjects: subjects, html: true}
	writeCombined(&text, parts)
	return writeOut(w, &text)
}

// WriteCombinedMarkdown writes several reports as one Markdown document.
func WriteCombinedMarkdown(subjects subject.Set, w io.Writer, parts []Part) error {
	text := document{subjects: subjects, markdown: true}
	writeCombined(&text, parts)
	return writeOut(w, &text)
}

// writeCombined writes the title, the overview table and then each
// report. The parts are all servers or all clients, as one run of
// clavesight scans servers or listens for clients, never both.
func writeCombined(text *document, parts []Part) {
	clients := false
	failed := 0
	servers := false
	for _, part := range parts {
		clients = clients || part.Client != nil
		servers = servers || part.Server != nil
		if part.Server == nil && part.Client == nil {
			failed++
		}
	}

	// Servers and clients together (--name naming both) are headed as
	// servers are, counting results rather than targets scanned.
	mixed := clients && servers
	clients = clients && !servers
	if mixed {
		title(text, "CLAVESIGHT REPORT")
		table(text, 0, [][]string{{"Results:", fmt.Sprint(len(parts))}})
	} else if clients {
		title(text, "CLAVESIGHT CLIENT REPORT")
		table(text, 0, [][]string{{"Clients:", fmt.Sprint(len(parts))}})
	} else {
		title(text, "CLAVESIGHT REPORT")
		scanned := fmt.Sprintf("%d scanned", len(parts)-failed)
		if failed > 0 {
			scanned += fmt.Sprintf(", %d failed", failed)
		}
		table(text, 0, [][]string{{"Targets:", scanned}})
	}

	// The overview: one row per part, in order.
	first := "TARGET"
	second := "SERVICE"
	if clients {
		first, second = "CLIENT", "PROTOCOL"
	}
	proof := "CERTIFICATE OR HOST KEY"
	if clients {
		proof = "CERTIFICATES ACCEPTED"
	}
	names := []string{first, second, "HARVEST NOW, DECRYPT LATER", proof, "OVERALL"}
	var rows [][]string
	var linked []bool // whether the row has a report to link to
	for _, part := range parts {
		name, kind, sum := partSummary(text.subjects, part)
		certificate := "not used"
		if sum.certificate != "" {
			certificate = summaryValue(sum.certificate)
		}
		rows = append(rows, []string{name, kind, summaryValue(sum.harvest), certificate, statusValue(sum)})
		linked = append(linked, part.Server != nil || part.Client != nil)
	}
	heading(text, "OVERVIEW")
	if text.html {
		htmlOverview(text, names, rows, linked)
	} else {
		namedTable(text, 0, names, rows)
	}

	// Then each report in full. Its own title is left out (combined),
	// as the heading above it names the server or client instead.
	text.combined = true
	for number, part := range parts {
		if part.Server == nil && part.Client == nil {
			continue
		}
		name, _, _ := partSummary(text.subjects, part)
		partHeading(text, number+1, name)
		if part.Server != nil {
			writeReport(text, part.Server)
		} else {
			writeClientReport(text, part.Client)
		}
	}
}

// partSummary gives the overview row of a part: its name, its service
// (servers) or protocol (clients), and its summary lines.
func partSummary(subjects subject.Set, part Part) (name, kind string, sum overview) {
	switch {
	case part.Server != nil:
		target := part.Server.Target
		return target.Host + " port " + target.Port.String(), part.Server.Service, serverSummary(subjects, part.Server)
	case part.Client != nil:
		client := part.Client.Client
		return client.IPAddress + " port " + client.Port.String(), clientProtocolText(part.Client), clientSummary(subjects, part.Client)
	}
	return part.Name, "scan failed: " + part.Failure, overview{harvest: "unknown", certificate: "unknown", status: "unknown"}
}

// serverSummary gives the summary lines of a server's report: those of
// the first part of the report that has them, in the order writeReport
// writes them (for SQL Server with both kinds of encryption, the usual
// one; for a followed redirect, the server scanned, not the one it
// points to). A web server's lines cover the QUIC (HTTP/3) service it
// advertised as well, if that was scanned (see withQUIC).
func serverSummary(subjects subject.Set, report *netreport.Server) overview {
	// The protocols that are subjects give their own.
	for _, s := range subjects.Servers {
		if s.Present(report) {
			return asOverview(s.Summary(report))
		}
	}
	return overview{harvest: "unknown", status: "unknown"}
}

// clientSummary gives the summary lines of a client's report, or
// "unknown" for a client that could not be read.
func clientSummary(subjects subject.Set, report *netreport.Client) overview {
	// The protocols that are subjects give their own.
	for _, s := range subjects.Clients {
		if s.Present(report) {
			return asOverview(s.Summary(report))
		}
	}
	return overview{harvest: "unknown", status: "unknown"}
}

// partHeading starts one report of a combined document, with the name of
// its server or client. On the web page it has an id ("part-3"), so the
// overview table can link to it.
func partHeading(text *document, number int, name string) {
	if text.html {
		closeList(text)
		text.refPart, text.refSection, text.refItem = number, 0, 0
		fmt.Fprintf(text, "<h1 id=\"part-%d\">%s</h1>\n", number, html.EscapeString(oneLine(name)))
		return
	}
	mdHeading(text, 1, name)
}

// htmlOverview writes the overview table of the web page. It is the
// table namedTable would write, except that the first cell of each row is
// a link to that report, if linked says it has one (a failed scan has
// none). The rows are in the same order as the parts, so row 3 links to
// "part-3".
func htmlOverview(text *document, names []string, rows [][]string, linked []bool) {
	closeList(text)
	fmt.Fprintln(text, "<table>")
	fmt.Fprint(text, "<thead><tr>")
	for _, name := range names {
		fmt.Fprintf(text, "<th scope=\"col\">%s</th>", html.EscapeString(oneLine(name)))
	}
	fmt.Fprintln(text, "</tr></thead>")
	fmt.Fprintln(text, "<tbody>")
	for i, row := range rows {
		fmt.Fprint(text, "<tr>")
		for column, cell := range row {
			if column == 0 && linked[i] {
				fmt.Fprintf(text, "<td><a href=\"#part-%d\">%s</a></td>", i+1, htmlCell(cell))
			} else {
				fmt.Fprintf(text, "<td>%s</td>", htmlCell(cell))
			}
		}
		fmt.Fprintln(text, "</tr>")
	}
	fmt.Fprintln(text, "</tbody>")
	fmt.Fprintln(text, "</table>")
}
