package output

// This file writes the text form of a host report: a scan of the machine
// clavesight ran on ("clavesight host"). It uses the same layout helpers
// as the server reports in text.go.

import (
	"fmt"
	"github.com/clavesight/clavesight/internal/subject"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// WriteHostText writes one host report as plain text.
func WriteHostText(subjects subject.Set, w io.Writer, report *hostreport.Report) error {
	return writeHost(w, report, &document{subjects: subjects})
}

// WriteHostMarkdown writes one host report as Markdown.
func WriteHostMarkdown(subjects subject.Set, w io.Writer, report *hostreport.Report) error {
	// The host report is long, so it starts with a table of contents.
	return writeHost(w, report, &document{subjects: subjects, markdown: true, contents: true, contentsAt: -1})
}

// WriteHostHTML writes one host report as a web page.
func WriteHostHTML(subjects subject.Set, w io.Writer, report *hostreport.Report) error {
	// The host report is long, so its page starts with a table of
	// contents.
	return writeHost(w, report, &document{subjects: subjects, html: true, contents: true, contentsAt: -1})
}

// writeHost writes one host report into text, which says whether it is to
// be plain text, Markdown or a web page.
func writeHost(w io.Writer, report *hostreport.Report, doc *document) error {
	text := *doc
	m := report.Machine

	title(&text, "CLAVESIGHT HOST REPORT")
	operatingSystem := m.OSName
	if m.OSID != "" {
		operatingSystem += " (" + m.OSID + ")"
	}
	machineID := m.MachineID
	if machineID != "" && m.MachineIDSource != "" {
		machineID += " (from " + m.MachineIDSource + ")"
	}
	packageManager := report.PackageManager
	if packageManager == "" {
		packageManager = "(none)"
	}
	rows := [][]string{{"Machine:", m.HostName}}
	if machineID != "" {
		rows = append(rows, []string{"Machine ID:", machineID})
	}
	rows = append(rows,
		[]string{"System:", operatingSystem},
		[]string{"Architecture:", m.Architecture},
		[]string{"Addresses:", noneIfEmpty(addressText(m))},
		[]string{"Administrator:", m.Administrator.YesNo()},
		[]string{"FIPS mode:", report.FIPSMode.OnOff()},
		[]string{"Packages from:", packageManager},
	)
	if chip := report.TPM; chip != nil {
		value := strings.TrimPrefix(chip.String(), "TPM ")
		if chip.Note != "" {
			value += " (" + chip.Note + ")"
		}
		rows = append(rows, []string{"TPM:", value})
	}
	// Scanned and Policy end the details table, as in every report.
	rows = append(rows,
		[]string{"Scanned:", fmt.Sprintf("%s, took %.1f seconds", report.ScanStarted.UTC().Format("2006-01-02 15:04:05 MST"), report.ScanDurationSeconds)},
		[]string{"Policy:", policyText(orNotJudged(report.Verdicts).Policy)},
	)
	table(&text, 0, rows)

	// The two summary lines, as in every report; the TLS and SSH readiness
	// answers are in the brackets of the first.
	summaryLines(&text, summariseHost(text.subjects, report.PQReadiness))
	// For a machine only: what the disk search covered, so the reader knows
	// what the rest of the report covers before reading it.
	writeDiskSearch(&text, report.DiskSearch)

	others := writeCryptographyFound(&text, report)
	drawHosts(&text, report, subject.PlaceEarly)
	drawHosts(&text, report, subject.PlaceUsual)
	drawHosts(&text, report, subject.PlaceConfigs)
	drawHosts(&text, report, subject.PlaceAfterConfigs)
	drawHosts(&text, report, subject.PlaceLate)
	drawHosts(&text, report, subject.PlaceFinal)
	writeOtherFindings(&text, report)
	writeOtherLibraries(&text, others)
	writeList(&text, "NOTES", "", readableNotes(notesWith(report.Notes, report.Verdicts)))
	writeList(&text, "PROBLEMS", "What the scan could not do, so the report may be incomplete there.", report.Problems)

	return writeOut(w, &text)
}

// drawHosts draws the sections of the subjects, and of the finders that have
// one, that belong in one place. Most are drawn after the SSH clients; some
// keep the place they always had among the others (subject.Placed).
func drawHosts(text *document, report *hostreport.Report, place subject.Place) {
	for _, s := range text.subjects.Hosts {
		if subject.PlaceOf(s) == place && s.Present(report) {
			s.Draw(report, orNotJudged(report.Verdicts), report.PQReadiness, drawing{text})
		}
	}
	for _, finder := range text.subjects.Finders { // drawn whether or not anything was found
		if drawn, ok := finder.(subject.Drawn); ok && subject.PlaceOf(finder) == place {
			drawn.Draw(report, orNotJudged(report.Verdicts), report.PQReadiness, drawing{text})
		}
	}
}

// writeOtherFindings lists the non-compliant findings that no other
// section shows with its verdict. Almost every finding is beside what it
// judges (a row's COMPLIANCE column, a host key, a root, a certificate), and
// listing them again here only repeated them (the user's choice,
// 2026-12-11), so the section is written only when something is left: a
// kind of finding added later, until its section shows it. The full list
// is in the JSON report and the readiness report made with -from.
// NOT COVERED BY POLICY follows in the same way.
func writeOtherFindings(text *document, report *hostreport.Report) {
	other := func(lines []string) []string {
		kept := []string{}
		for _, line := range tableFindings(text.subjects, report, lines) {
			if !shownInItsSection(text.subjects, line) {
				kept = append(kept, line)
			}
		}
		return kept
	}
	verdicts := orNotJudged(report.Verdicts)
	writeList(text, "OTHER NON-COMPLIANT FINDINGS", "Non-compliant items not shown in the sections above.", other(verdicts.NonCompliant))
	writeList(text, "NOT COVERED BY POLICY", "Items the policy has no rule for, so they are neither compliant nor non-compliant.", other(verdicts.NotCovered))
}

// shownInItsSection says whether a finding is shown, with its verdict, in
// the section about it. Each subject and finder that shows its findings
// says how they are named (subject.Showing), so a new kind needs nothing
// here.
func shownInItsSection(subjects subject.Set, finding string) bool {
	showing := func(shown subject.Shown) bool {
		for _, start := range shown.Starts {
			if strings.HasPrefix(finding, start) {
				return true
			}
		}
		for _, part := range shown.Contains {
			if strings.Contains(finding, part) {
				return true
			}
		}
		return false
	}
	for _, s := range subjects.Hosts {
		if shows, ok := s.(subject.Showing); ok && showing(shows.Shown()) {
			return true
		}
	}
	for _, finder := range subjects.Finders {
		if shows, ok := finder.(subject.Showing); ok && showing(shows.Shown()) {
			return true
		}
	}
	return false
}

// writeDiskSearch says what the disk search covered. It comes straight
// after the summary lines, before the findings (the user's choice): it
// tells the reader what the rest of the report covers. Reports saved
// without a disk search have none.
func writeDiskSearch(text *document, d *hostreport.DiskSearch) {
	if d == nil {
		return
	}
	heading(text, "DISK SEARCH")
	explain(text, "Where the scan looked for cryptography on this machine's disks.")
	notRead := fmt.Sprintf("%d folders, %d archives", d.FoldersNotRead, d.ArchivesNotRead)
	if len(d.NotReadExamples) > 0 {
		notRead += " (the JSON report names the first " + strconv.Itoa(len(d.NotReadExamples)) + " folders)"
	}
	table(text, 2, [][]string{
		{"Searched:", fmt.Sprintf("%s (%d folders, %d files, in %.1f seconds)", strings.Join(d.Started, ", "), d.Folders, d.Files, d.Seconds)},
		{"Ignored:", noneIfEmpty(strings.Join(d.Skipped, "; "))},
		{"Not readable:", notRead},
	})
}

// nonEmpty keeps the values that are not empty.
func nonEmpty(values ...string) []string {
	kept := []string{}
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

// withNote adds a note in brackets after a value, if there is one.
func withNote(value, note string) string {
	if note == "" {
		return value
	}
	return value + " (" + note + ")"
}

// placeText is a part's path, with its container or image and any copies.
func placeText(part hostreport.PartGroup) string {
	text := part.Path + part.Copies()
	if part.In != "" {
		text = "[" + part.In + "] " + text
	}
	return text
}

// addressText lists the machine's addresses, marking those on networks
// inside the machine.
func addressText(m hostreport.Machine) string {
	list := []string{}
	for _, address := range m.Addresses {
		if slices.Contains(m.InternalAddresses, address) {
			address += " (inside this machine)"
		}
		list = append(list, address)
	}
	return strings.Join(list, ", ")
}

// upperFirst gives a phrase a capital first letter, to start a sentence.
func upperFirst(words string) string {
	if words == "" {
		return words
	}
	return strings.ToUpper(words[:1]) + words[1:]
}
