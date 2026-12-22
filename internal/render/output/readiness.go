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
// key exchange; certificate or host key; and overall.

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
)

// WriteReadinessText writes the readiness report as plain text.
func WriteReadinessText(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects}
	writeReadiness(&text, report, "")
	return writeOut(w, &text)
}

// WriteReadinessMarkdown writes the readiness report as Markdown.
func WriteReadinessMarkdown(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects, markdown: true}
	writeReadiness(&text, report, "")
	return writeOut(w, &text)
}

// howToRead explains the answers of the readiness report.
const howToRead = howToReadKeyExchange + " " + howToReadCertificate + " \"Overall\" is the two together, under the policy. " +
	"Each answer is the one in that result's own summary."

// writeReadiness writes every section of the readiness report as text or
// Markdown. On the web page of "report --full" the sections are drawn by
// the page of the readiness report itself (readiness_html.go), so that both
// have the same boxes, filters and sorting: overview is that overview, as
// the page writes it, and is empty for the other formats.
func writeReadiness(text *document, report *estate.Report, overview string) {
	title(text, "CLAVESIGHT READINESS REPORT")
	made := report.Made.UTC().Format("2006-01-02 15:04:05 UTC")
	if overview != "" { // a web page: one line, and how to read it folded away (frame.go)
		writeHeader(text, [][]string{{"Results file:", report.Source}, {"Made:", made}, {"Policy:", policyText(report.Policy)}, {notTrustedLabel, notTrustedText(report.Trust)}},
			[]headline{{"Results file:", ""}, {"Made:", "made "}, {"Policy:", "policy: "}}, "")
		writeHowToRead(text, howToRead+" The search box and the Show menu find rows, and the contents list jumps to a table.")
		closeList(text)
		fmt.Fprintln(text, overview)
		return
	}
	rows := [][]string{{"Results file:", report.Source}, {"Made:", made}, {"Policy:", policyText(report.Policy)}}
	if not := notTrustedText(report.Trust); not != "" {
		rows = append(rows, []string{notTrustedLabel, not})
	}
	table(text, 0, rows)
	fmt.Fprintln(text)
	noteAt(text, 0, howToRead)

	// On a web page, the letters the references of its rows start with (see
	// document.refLetter): T for the totals, then one for each section.
	defer func() { text.refLetter = "" }()
	text.refLetter = "T"
	writeReadinessCounts(text, report)

	text.refLetter = "S"
	heading(text, "SERVERS")
	explain(text, "Every server in the results file, with the answers of its own summary.")
	rows = [][]string{{"SERVER", "SERVICE", "KEY EXCHANGE", "CERTIFICATE OR HOST KEY", "OVERALL", "REASON", "MACHINE"}}
	for _, item := range report.Servers {
		keyExchange, proof, overall := itemAnswers(item)
		rows = append(rows, []string{item.Name, item.Service, keyExchange, proof, overall, keyExchangeReason(item), machineText(item)})
	}
	readinessTable(text, rows, "No server scans in the results file.")

	text.refLetter = "M"
	heading(text, "MACHINES")
	explain(text, "Every machine scanned with \"clavesight host\", with the answers of its own summary.")
	if len(report.Machines) == 0 {
		note(text, "(none found)")
		note(text, "Run \"clavesight host\" on each machine to see why its servers are not protected.")
	}
	for _, item := range report.Machines {
		writeReadinessMachine(text, item, report.Answers)
	}

	if len(report.Images) > 0 {
		text.refLetter = "I"
		heading(text, "CONTAINER IMAGES")
		explain(text, "The container images found on the machines, each judged on its own software.")
		rows = [][]string{{"IMAGE", "MACHINE", "KEY EXCHANGE", "REASON"}}
		for _, item := range report.Images {
			keyExchange, _, _ := itemAnswers(item)
			rows = append(rows, []string{item.Name, strings.TrimPrefix(item.Service, "on "), keyExchange, strings.Join(item.Reasons, "; ")})
		}
		readinessTable(text, rows, "")
	}

	if len(report.Clients) > 0 {
		text.refLetter = "C"
		heading(text, "CLIENTS")
		explain(text, "The clients recorded in listening mode, with the answers of their own summaries.")
		rows = [][]string{{"CLIENT", "PROTOCOL", "KEY EXCHANGE", "CERTIFICATES ACCEPTED", "OVERALL", "REASON", "MACHINE"}}
		for _, item := range report.Clients {
			keyExchange, proof, overall := itemAnswers(item)
			rows = append(rows, []string{item.Name, item.Service, keyExchange, proof, overall, keyExchangeReason(item), machineText(item)})
		}
		readinessTable(text, rows, "")
	}

	text.refLetter = "N"
	writeList(text, "NOT SCANNED", "The targets whose latest scan failed, so they have no answer.", report.NotScanned)
}

// writeReadinessCounts writes how many servers, machines, clients and images
// gave each answer: key exchange, then overall (which an image does not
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
	// Machines and images have words of their own for key exchange, so they
	// are counted apart from the servers and clients.
	software := []group{groups[1]}
	if len(report.Images) > 0 {
		software = append(software, group{"Images", report.Images})
	}
	counts("KEY EXCHANGE", estate.KeyExchangeWords, estate.KeyExchangeOf, []group{groups[0], groups[2]})
	fmt.Fprintln(text)
	counts("KEY EXCHANGE", estate.MachineWords, estate.KeyExchangeOf, software)
	fmt.Fprintln(text)
	counts("OVERALL", estate.OverallWords, estate.OverallOf, groups)
}

// itemAnswers gives an item's three answers, each marked with its level as
// in the summary it comes from.
func itemAnswers(item estate.Item) (keyExchange, proof, overall string) {
	sum := subject.Summary{KeyExchange: judgement.Line{State: item.KeyExchange()}, Certificate: judgement.Line{State: item.Proof()}, Status: judgement.Line{State: item.Overall()}}
	return summaryValue(sum.KeyExchange), summaryValue(sum.Certificate), statusValue(sum)
}

// keyExchangeReason is the reason beside a key exchange answer: the one its
// summary gives, or else the reasons for the key exchange answer.
func keyExchangeReason(item estate.Item) string {
	if item.KeyExchangeReason() != "" {
		return item.KeyExchangeReason()
	}
	return strings.Join(item.Reasons, "; ")
}

// readinessTable writes a section's table, or "(none found)" and a note
// saying why when it has no rows (only the column names).
func readinessTable(text *document, rows [][]string, empty string) {
	if len(rows) == 1 {
		table(text, 2, nil)
		if empty != "" {
			note(text, empty)
		}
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
// on, with its key exchange answer, or why that could not be told.
func machineText(item estate.Item) string {
	switch {
	case item.RunsOn != "":
		return item.RunsOn + " (" + summaryValue(judgement.Line{State: item.RunsOnKeyExchange}) + ")"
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
	keyExchange, proof, overall := itemAnswers(item)
	rows := [][]string{{"Key exchange:", keyExchange}, {"Certificates:", proof}, {"Overall:", overall}}
	if item.AnswerFor(hostreport.AnswerTLS) != "" {
		rows = append(rows, []string{"TLS:", answerText(item.AnswerFor(hostreport.AnswerTLS))}, []string{"SSH:", answerText(item.AnswerFor(hostreport.AnswerSSH))})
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
