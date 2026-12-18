package output

// This file writes the post-quantum readiness report of a whole
// environment (clavesight -from results.jsonl) as plain text or Markdown,
// with the same layout helpers as every other report. The report itself is
// built by package estate (estate.Build). The web page with its site filter
// (readiness_html.go) and the CSV (readiness_csv.go) are laid out
// differently, so they have files of their own.
//
// Layout (the user's choice, 2026-12-12): servers, clients and container
// images are one table each, one row per item; each machine has a small
// block of its own, as it has many details. Everything is worst first, as
// estate.Build sorts it.

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
)

// WriteReadinessText writes the readiness report as plain text.
func WriteReadinessText(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects}
	writeReadiness(&text, report)
	return writeOut(w, &text)
}

// WriteReadinessMarkdown writes the readiness report as Markdown.
func WriteReadinessMarkdown(subjects subject.Set, w io.Writer, report *estate.Report) error {
	text := document{subjects: subjects, markdown: true}
	writeReadiness(&text, report)
	return writeOut(w, &text)
}

// writeReadiness writes every section of the readiness report.
func writeReadiness(text *document, report *estate.Report) {
	title(text, "CLAVESIGHT READINESS REPORT")
	table(text, 0, [][]string{
		{"Results file:", report.Source},
		{"Made:", report.Made.UTC().Format("2006-01-02 15:04:05 UTC")},
	})
	fmt.Fprintln(text)
	noteAt(text, 0, "Ready means post-quantum key exchange can be used. Certificates and signatures are not considered "+
		"in the answers: a machine's certificates are listed under it for information.")

	// The counts, worst first, as the answers are listed.
	fmt.Fprintln(text)
	counts := [][]string{{"", "NOT READY", "PARTLY", "UNKNOWN", "READY", "TOTAL"}}
	count := func(name string, items []estate.Item) {
		c := estate.CountItems(items)
		counts = append(counts, []string{name, fmt.Sprint(c.No), fmt.Sprint(c.Partly), fmt.Sprint(c.Unknown), fmt.Sprint(c.Yes), fmt.Sprint(c.Total)})
	}
	count("Servers", report.Servers)
	count("Machines", report.Machines)
	count("Clients", report.Clients)
	if len(report.Images) > 0 {
		count("Images", report.Images)
	}
	headedTable(text, 0, counts)
	if none := estate.CountItems(report.Machines).None; none > 0 {
		noteAt(text, 0, fmt.Sprintf("Machines with no TLS or SSH software found: %d.", none))
	}
	if only := estate.SettingsOnly(report.Machines); only > 0 {
		noteAt(text, 0, fmt.Sprintf("Machines that need only settings changed, with no newer software: %d.", only))
	}

	heading(text, "SERVERS")
	explain(text, "Every server in the results file: can a client use post-quantum key exchange with it?")
	rows := [][]string{{"SERVER", "SERVICE", "POST-QUANTUM", "REASON", "MACHINE"}}
	for _, item := range report.Servers {
		rows = append(rows, []string{item.Name, item.Service, answerText(item.Answer), strings.Join(item.Reasons, "; "), machineText(item)})
	}
	readinessTable(text, rows, "No server scans in the results file.")

	heading(text, "MACHINES")
	explain(text, "Every machine scanned with \"clavesight host\": can its TLS and SSH software use post-quantum key exchange?")
	if len(report.Machines) == 0 {
		note(text, "(none found)")
		note(text, "Run \"clavesight host -save ...\" on each machine to see why its servers are not ready.")
	}
	for _, item := range report.Machines {
		writeReadinessMachine(text, item, report.Answers)
	}

	if len(report.Images) > 0 {
		heading(text, "CONTAINER IMAGES")
		explain(text, "The container images found on the machines, each judged on its own software.")
		rows = [][]string{{"IMAGE", "MACHINE", "POST-QUANTUM", "REASON"}}
		for _, item := range report.Images {
			rows = append(rows, []string{item.Name, strings.TrimPrefix(item.Service, "on "), answerText(item.Answer), strings.Join(item.Reasons, "; ")})
		}
		readinessTable(text, rows, "")
	}

	if len(report.Clients) > 0 {
		heading(text, "CLIENTS")
		explain(text, "The clients recorded in listening mode: do they offer post-quantum key exchange?")
		rows = [][]string{{"CLIENT", "PROTOCOL", "POST-QUANTUM", "REASON", "MACHINE"}}
		for _, item := range report.Clients {
			rows = append(rows, []string{item.Name, item.Service, answerText(item.Answer), strings.Join(item.Reasons, "; "), machineText(item)})
		}
		readinessTable(text, rows, "")
	}

	writeList(text, "NOT SCANNED", "The targets whose latest scan failed, so they have no answer.", report.NotScanned)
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
	headedTable(text, 2, rows)
}

// machineText is the MACHINE column: the machine a server or client runs
// on, with its answer, or why that could not be told.
func machineText(item estate.Item) string {
	switch {
	case item.RunsOn != "":
		return item.RunsOn + " (" + answerText(item.RunsOnAnswer) + ")"
	case item.NotLinked != "":
		return "not known: " + item.NotLinked
	}
	return ""
}

// writeReadinessMachine writes one machine's block: its answers, why, its
// certificates (for information) and the servers it runs.
func writeReadinessMachine(text *document, item estate.Item, answers []subject.MachineAnswer) {
	name := item.Name
	if item.Service != "" {
		name += " (" + item.Service + ")"
	}
	subheading(text, name)
	rows := [][]string{{"Post-quantum:", answerText(item.Answer)}}
	if fix := hostreport.FixText(item.Fixes); fix != "" {
		rows = append(rows, []string{"To fix:", fix})
	}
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
	if item.Certificates != "" {
		label(text, 4, "Certificates (information only): "+hostreport.AnswerWord(item.Certificates))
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
	return append(kept, fmt.Sprintf("... and %d more certificates (all are listed with -report csv, html or json)", len(lines)-maxCertificateLines))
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
		kept = slices.Insert(kept, after, fmt.Sprintf("... and %d more %s (all are listed with -report csv, html or json)", more, plural))
	}
	return kept
}
