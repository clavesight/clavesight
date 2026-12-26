package output

// This file writes several reports as one web page or one Markdown
// document: the servers of a targets list (clavesight --targets), or the
// clients seen in listening mode (clavesight listen --count 5). It is
// only used for --format html and markdown; the text report just prints one
// report after another, and JSON has one document per report.
//
// A Markdown document starts with a title and an overview table: one row
// per server or client, with its summary lines (key exchange;
// certificate or host key; PQ readiness). The web page is the readiness report's
// (readiness_full.go). Then come the full reports, one after another, each under
// a heading that names its server or client. A scan that failed has a
// row in the table, saying why, and no report.

import (
	"fmt"
	"html"
	"io"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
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

// WriteCombinedHTML writes several reports as one web page: the readiness
// report's overview of them, with its boxes, search and sorting, and then
// each report (as "clavesight report --full" does for a results file). The
// parts are judged as saved results would be, so the overview lists the
// worst first, not in the order of the targets.
func WriteCombinedHTML(subjects subject.Set, w io.Writer, parts []Part) error {
	var servers, clients []results.Record
	var failed []string
	now := time.Now().UTC()
	for _, part := range parts {
		switch {
		case part.Server != nil:
			servers = append(servers, results.Record{Kind: results.KindServer, Server: part.Server, SavedAt: now})
		case part.Client != nil:
			clients = append(clients, results.Record{Kind: results.KindClient, Client: part.Client, SavedAt: now})
		default:
			failed = append(failed, part.Name+": "+part.Failure)
		}
	}
	report := estate.Build(subjects, servers, clients, nil, failed, "this run")
	nameByTarget(subjects, report, parts)
	return writeReadinessFull(w, report, &document{subjects: subjects, html: true})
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

	// One policy judges every report, so the first that has one names it.
	for _, part := range parts {
		if info := partPolicy(part); info != nil {
			table(text, 0, [][]string{{policyLabel, policyText(info)}})
			break
		}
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
	names := []string{first, second, "KEY EXCHANGE", proof, strings.ToUpper(judgement.StatusLabel)}
	var rows [][]string
	for _, part := range withHTTP3(parts) {
		name, kind, sum := partSummary(text.subjects, part)
		certificate := sum.Proof()
		if sum.Certificate.State != "" {
			certificate = summaryValue(sum.Certificate)
		}
		rows = append(rows, []string{name, kind, summaryValue(sum.KeyExchange), certificate, statusValue(sum)})
	}
	heading(text, "OVERVIEW")
	namedTable(text, 0, names, rows)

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

// withHTTP3 is the parts with the HTTP/3 service of each web server after it,
// as the overview has a row for each.
func withHTTP3(parts []Part) []Part {
	all := []Part{}
	for _, part := range parts {
		all = append(all, part)
		if part.Server != nil && part.Server.QUICScan != nil {
			all = append(all, Part{Server: part.Server.QUICScan})
		}
	}
	return all
}

// partSummary gives the overview row of a part: its name, its service
// (servers) or protocol (clients), and its summary lines.
func partSummary(subjects subject.Set, part Part) (name, kind string, sum subject.Summary) {
	switch {
	case part.Server != nil:
		target := part.Server.Target
		return target.Host + " port " + target.Port.String(), part.Server.Service, serverSummary(subjects, part.Server)
	case part.Client != nil:
		client := part.Client.Client
		return client.IPAddress + " port " + client.Port.String(), clientProtocolText(part.Client), clientSummary(subjects, part.Client)
	}
	return part.Name, "scan failed: " + part.Failure, failedSummary
}

// partPolicy is the policy a part was judged with, nil if it was not.
func partPolicy(part Part) *policyinfo.Info {
	switch {
	case part.Server != nil:
		return serverVerdicts(part.Server).Policy
	case part.Client != nil:
		return clientVerdicts(part.Client).Policy
	}
	return nil
}

// failedSummary is the summary of a target whose scan failed.
var failedSummary = subject.Summary{KeyExchange: judgement.Line{State: judgement.Unknown},
	Certificate: judgement.Line{State: judgement.Unknown}, Status: judgement.Line{State: judgement.Unknown}}

// serverSummary gives the summary lines of a server's report.
func serverSummary(subjects subject.Set, report *netreport.Server) subject.Summary {
	return subjects.ServerSummary(report)
}

// clientSummary gives the summary lines of a client's report.
func clientSummary(subjects subject.Set, report *netreport.Client) subject.Summary {
	return subjects.ClientSummary(report)
}

// partHeading starts one report of a combined document, with the name of
// its server or client. On the web page it has an id ("part-3"), so the
// overview table can link to it.
func partHeading(text *document, number int, name string) {
	if text.html {
		startGroup(text)
		text.refPart, text.refSection, text.refItem = number, 0, 0
		fmt.Fprintf(text, "<h1 id=\"part-%d\">%s</h1>\n", number, html.EscapeString(oneLine(name)))
		return
	}
	mdHeading(text, 1, name)
}

// nameByTarget names each row of the overview by its target ("example.com
// port 443"), as the Markdown overview does. A saved result is named with
// the machine that scanned it too, which only tells two networks apart and
// is noise in the results of one run. A row that is the redirect of another
// keeps its longer name.
func nameByTarget(subjects subject.Set, report *estate.Report, parts []Part) {
	names := map[*netreport.Server]string{}
	clients := map[*netreport.Client]string{}
	for _, part := range withHTTP3(parts) {
		name, _, _ := partSummary(subjects, part)
		switch {
		case part.Server != nil:
			names[part.Server] = name
		case part.Client != nil:
			clients[part.Client] = name
		}
	}
	for i, item := range report.Servers {
		quic, _ := results.HTTP3Record(*item.Record)
		switch {
		case item.Name == results.ServerLabel(*item.Record):
			report.Servers[i].Name = names[item.Record.Server]
		case quic.Server != nil && item.Name == results.ServerLabel(quic):
			report.Servers[i].Name = names[quic.Server]
		}
	}
	for i, item := range report.Clients {
		report.Clients[i].Name = clients[item.Record.Client]
	}
}
