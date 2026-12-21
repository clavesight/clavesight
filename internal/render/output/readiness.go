package output

// This file writes the post-quantum readiness report of a whole
// environment (clavesight report results.jsonl) as plain text or Markdown,
// with the same layout helpers as every other report. The report itself is
// built by package estate (estate.Build). The web page with its site filter
// (readiness_html.go) and the CSV (readiness_csv.go) are laid out
// differently, so they have files of their own.
//
// Layout (the user's choice, 2026-12-12): servers, clients and container
// images are one table each, one row per item; each machine has a small
// block of its own, as it has many details. Everything is worst first, as
// estate.Build sorts it. The answers are those of each result's own summary:
// harvest now, decrypt later; certificate or host key; and overall.

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
)

// WriteReadinessText writes the readiness report as plain text.
func WriteReadinessText(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects}
	writeReadiness(&text, report, nil)
	return writeOut(w, &text)
}

// WriteReadinessMarkdown writes the readiness report as Markdown.
func WriteReadinessMarkdown(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects, markdown: true}
	writeReadiness(&text, report, nil)
	return writeOut(w, &text)
}

// readinessLinks says which report of a combined page or document belongs
// to each row, so that the overview can link to it (see WriteReadinessFull).
// Parts are numbered from 1; 0 means none.
type readinessLinks struct{ servers, machines, clients []int }

// writeReadiness writes every section of the readiness report. links is nil
// when the reports do not follow.
func writeReadiness(text *document, report *estate.Report, links *readinessLinks) {
	full := links != nil // the reports follow: the page can search and sort the overview
	if links == nil {
		links = &readinessLinks{}
	}
	title(text, "CLAVESIGHT READINESS REPORT")
	table(text, 0, [][]string{
		{"Results file:", report.Source},
		{"Made:", report.Made.UTC().Format("2006-01-02 15:04:05 UTC")},
	})
	fmt.Fprintln(text)
	noteAt(text, 0, "\"Harvest now, decrypt later\" says whether traffic recorded today could be read by a future "+
		"quantum computer, which depends on the key exchange. \"Overall\" also counts the certificate or host "+
		"key. Each answer is the one in that result's own summary.")
	if full && text.html {
		writeOverviewSearch(text)
	}

	// On a web page, the letters the references of its rows start with (see
	// document.refLetter): T for the totals, then one for each section.
	defer func() { text.refLetter = "" }()
	text.refLetter = "T"
	writeReadinessCounts(text, report)

	text.refLetter = "S"
	heading(text, "SERVERS")
	explain(text, "Every server in the results file, with the answers of its own summary.")
	rows := [][]string{{"SERVER", "SERVICE", "HARVEST NOW", "CERTIFICATE OR HOST KEY", "OVERALL", "REASON", "MACHINE"}}
	for _, item := range report.Servers {
		harvest, proof, overall := itemAnswers(item)
		rows = append(rows, []string{item.Name, item.Service, harvest, proof, overall, harvestReason(item), machineText(item)})
	}
	readinessTable(text, rows, links.servers, "No server scans in the results file.")

	text.refLetter = "M"
	heading(text, "MACHINES")
	explain(text, "Every machine scanned with \"clavesight host\", with the answers of its own summary.")
	if len(report.Machines) == 0 {
		note(text, "(none found)")
		note(text, "Run \"clavesight host\" on each machine to see why its servers are not protected.")
	}
	for i, item := range report.Machines {
		if text.html && full { // so that the overview's search can hide the whole block
			fmt.Fprintln(text, `<div class="machine">`)
		}
		writeReadinessMachine(text, item, report.Answers)
		if text.html && i < len(links.machines) && links.machines[i] > 0 {
			fmt.Fprintf(text, "<p><a href=\"#part-%d\">Full report</a></p>\n", links.machines[i])
		}
		if text.html && full {
			closeList(text)
			fmt.Fprintln(text, "</div>")
		}
	}

	if len(report.Images) > 0 {
		text.refLetter = "I"
		heading(text, "CONTAINER IMAGES")
		explain(text, "The container images found on the machines, each judged on its own software.")
		rows = [][]string{{"IMAGE", "MACHINE", "HARVEST NOW", "REASON"}}
		for _, item := range report.Images {
			harvest, _, _ := itemAnswers(item)
			rows = append(rows, []string{item.Name, strings.TrimPrefix(item.Service, "on "), harvest, strings.Join(item.Reasons, "; ")})
		}
		readinessTable(text, rows, nil, "")
	}

	if len(report.Clients) > 0 {
		text.refLetter = "C"
		heading(text, "CLIENTS")
		explain(text, "The clients recorded in listening mode, with the answers of their own summaries.")
		rows = [][]string{{"CLIENT", "PROTOCOL", "HARVEST NOW", "CERTIFICATES ACCEPTED", "OVERALL", "REASON", "MACHINE"}}
		for _, item := range report.Clients {
			harvest, proof, overall := itemAnswers(item)
			rows = append(rows, []string{item.Name, item.Service, harvest, proof, overall, harvestReason(item), machineText(item)})
		}
		readinessTable(text, rows, links.clients, "")
	}

	text.refLetter = "N"
	writeList(text, "NOT SCANNED", "The targets whose latest scan failed, so they have no answer.", report.NotScanned)
}

// writeOverviewSearch writes the search box of the overview on a web page
// with the reports after it. The page's script (html_script.go) hides the
// rows of the overview's tables and the machines that do not hold what is
// typed; the reports themselves are not searched, as the browser's own
// search does that.
func writeOverviewSearch(text *document) {
	fmt.Fprintln(text, `<p class="filter"><input id="overview-search" type="search" placeholder="Search the overview" aria-label="Search the overview"></p>`)
}

// writeReadinessCounts writes how many servers, machines, clients and images
// gave each answer: harvest now, then overall (which an image does not
// have). Worst first, as the answers are listed.
func writeReadinessCounts(text *document, report *estate.Report) {
	type group struct {
		name  string
		items []estate.Item
	}
	groups := []group{{"Servers", report.Servers}, {"Machines", report.Machines}, {"Clients", report.Clients}}
	counts := func(first string, words []string, word func(estate.Item) string, groups []group) {
		names := []string{first}
		for _, answer := range words {
			names = append(names, strings.ToUpper(answer))
		}
		rows := [][]string{append(names, "TOTAL")}
		for _, group := range groups {
			row := []string{group.name}
			for _, count := range estate.CountWords(group.items, words, word) {
				row = append(row, fmt.Sprint(count))
			}
			rows = append(rows, append(row, fmt.Sprint(len(group.items))))
		}
		headedTable(text, 0, rows)
	}
	fmt.Fprintln(text)
	if none := estate.NoSoftware(report.Machines); none > 0 {
		noteAt(text, 0, fmt.Sprintf("Machines with no TLS or SSH software found: %d.", none))
	}
	withImages := groups
	if len(report.Images) > 0 {
		withImages = append(slices.Clone(groups), group{"Images", report.Images})
	}
	counts("HARVEST NOW", estate.HarvestWords, estate.HarvestNowOf, withImages)
	fmt.Fprintln(text)
	counts("OVERALL", estate.OverallWords, estate.OverallOf, groups)
}

// itemAnswers gives an item's three answers, each marked with its level as
// in the summary it comes from.
func itemAnswers(item estate.Item) (harvest, proof, overall string) {
	sum := overview{harvest: item.HarvestNow, certificate: item.Proof, status: item.Overall}
	return summaryValue(sum.harvest), summaryValue(sum.certificate), statusValue(sum)
}

// harvestReason is the reason beside a harvest now answer: the one its
// summary gives, or else the reasons for the key exchange answer.
func harvestReason(item estate.Item) string {
	if item.HarvestReason != "" {
		return item.HarvestReason
	}
	return strings.Join(item.Reasons, "; ")
}

// readinessTable writes a section's table, or "(none found)" and a note
// saying why when it has no rows (only the column names). links, if given,
// has the part of a combined web page that each row's first cell links to.
func readinessTable(text *document, rows [][]string, links []int, empty string) {
	if len(rows) == 1 {
		table(text, 2, nil)
		if empty != "" {
			note(text, empty)
		}
		return
	}
	if text.html && links != nil {
		htmlLinkedTable(text, rows, true, links)
		return
	}
	// In plain text the three answers stay side by side, so that rows can
	// be compared: the widest is "CERTIFICATE OR HOST KEY", and names give
	// up room for them.
	text.widestShort, text.widestFirst = answerColumn, answerNames
	headedTable(text, 2, rows)
	text.widestShort, text.widestFirst = 0, 0
}

// The widths readinessTable lays its plain text tables out with.
const (
	answerColumn = 24
	answerNames  = 32
)

// machineText is the MACHINE column: the machine a server or client runs
// on, with its harvest now answer, or why that could not be told.
func machineText(item estate.Item) string {
	switch {
	case item.RunsOn != "":
		return item.RunsOn + " (" + summaryValue(item.RunsOnHarvestNow) + ")"
	case item.NotLinked != "":
		return "not known: " + item.NotLinked
	}
	return ""
}

// writeReadinessMachine writes one machine's block: its answers, why, its
// certificates and the servers it runs.
func writeReadinessMachine(text *document, item estate.Item, answers []subject.MachineAnswer) {
	name := item.Name
	if item.Service != "" {
		name += " (" + item.Service + ")"
	}
	subheading(text, name)
	harvest, proof, overall := itemAnswers(item)
	rows := [][]string{{"Harvest now, decrypt later:", harvest}, {"Certificates:", proof}, {"Overall:", overall}}
	if item.TLS != "" {
		rows = append(rows, []string{"TLS:", answerText(item.TLS)}, []string{"SSH:", answerText(item.SSH)})
	}
	for _, own := range answers { // VPN, data at rest
		if answer := item.AnswerFor(own.Protocol); answer != "" {
			rows = append(rows, []string{own.Label + ":", answerText(answer)})
		}
	}
	if item.TPM != "" {
		rows = append(rows, []string{"TPM:", item.TPM})
	}
	if len(item.Serves) > 0 {
		rows = append(rows, []string{"Serves:", strings.Join(item.Serves, ", ")})
	}
	table(text, 4, rows)

	if reasons := shortenedReasons(text.subjects, item.Reasons); len(reasons) > 0 {
		label(text, 4, "Why:")
		for _, reason := range reasons {
			bulletAt(text, 6, reason)
		}
	}
	if len(item.CertificateLines) > 0 {
		label(text, 4, "Certificates found:")
		for _, certificate := range firstFewCertificates(item.CertificateLines) {
			bulletAt(text, 6, certificate)
		}
	}
}

// maxCertificateLines is how many of a machine's certificates are listed;
// the CSV, web page and JSON list them all.
const maxCertificateLines = 5

// firstFewCertificates keeps the first few certificates, and says how many
// were left out.
func firstFewCertificates(lines []string) []string {
	if len(lines) <= maxCertificateLines {
		return lines
	}
	kept := slices.Clone(lines[:maxCertificateLines])
	return append(kept, fmt.Sprintf("... and %d more certificates (all are listed with `--format` csv, html or json)", len(lines)-maxCertificateLines))
}

// shortenedReasons leaves out all but the first few of a kind the finders
// say there can be dozens of (a developer's Go programs), which would bury
// everything else. The CSV, web page and JSON list them all.
func shortenedReasons(subjects subject.Set, reasons []string) []string {
	for _, finder := range subjects.Finders {
		if crowded, ok := finder.(subject.Crowded); ok {
			reasons = shortenCrowd(reasons, crowded)
		}
	}
	return reasons
}

// shortenCrowd keeps the first few reasons of one crowded kind, and says
// how many more there are where the last kept one was.
func shortenCrowd(reasons []string, crowded subject.Crowded) []string {
	prefix, limit, plural := crowded.Crowd()
	kept := []string{}
	count, after := 0, 0 // after: where the "and more" line goes
	for _, reason := range reasons {
		if strings.HasPrefix(reason, prefix) {
			count++
			if count > limit {
				continue
			}
			after = len(kept) + 1
		}
		kept = append(kept, reason)
	}
	if more := count - limit; more > 0 {
		kept = slices.Insert(kept, after, fmt.Sprintf("... and %d more %s (all are listed with `--format` csv, html or json)", more, plural))
	}
	return kept
}
