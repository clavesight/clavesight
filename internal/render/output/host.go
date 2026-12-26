package output

// This file writes the text form of a host report: a scan of the machine
// clavesight ran on ("clavesight host"). It uses the same layout helpers
// as the server reports in text.go.

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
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
	return writeHost(w, report, &document{subjects: subjects, html: true})
}

// writeHost writes one host report into doc, which says whether it is to
// be plain text, Markdown or a web page.
func writeHost(w io.Writer, report *hostreport.Report, doc *document) error {
	text := *doc
	writeHostReport(&text, report)
	return writeOut(w, &text)
}

// writeHostReport writes one machine's report into a document: on its own
// (writeHost), or as one of several (readiness_full.go).
func writeHostReport(text *document, report *hostreport.Report) {
	m := report.Machine

	// The host report is long: all its sections start closed, and its
	// contents is the way in (another report's first section starts open).
	text.allClosed = true
	defer func() { text.allClosed = false }()

	title(text, "CLAVESIGHT HOST REPORT")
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
		[]string{policyLabel, policyText(orNotJudged(report.Verdicts).Policy)},
		[]string{notTrustedLabel, notTrustedText(report.Trust)},
	)
	writeHeader(text, rows, []headline{{"Machine:", ""}, {"System:", ""}, {"Scanned:", "scanned "}}, "Machine details")

	// The two summary lines, as in every report; the TLS and SSH readiness
	// answers are in the brackets of the first.
	text.machine = true
	defer func() { text.machine = false }() // a client's report can follow on the same page
	summaryLines(text, summariseHost(text.subjects, report))
	// For a machine only: what the disk search covered, so the reader knows
	// what the rest of the report covers before reading it.
	writeDiskSearch(text, report.DiskSearch)

	// Then each topic, with everything about it: the TLS and SSH software is
	// the first thing in its section.
	found := gatherSoftware(text, report)
	for _, section := range subject.Sections {
		beginTopic(text, section)
		if section == subject.SectionTLS || section == subject.SectionSSH {
			found.write(text, report, section)
		}
		for _, place := range []subject.Place{subject.PlaceEarly, subject.PlaceUsual, subject.PlaceConfigs, subject.PlaceAfterConfigs, subject.PlaceLate, subject.PlaceFinal} {
			drawHosts(text, report, section, place)
		}
		endTopic(text)
	}
	// The last of the details, then what is left over: a web page has them in
	// parts of their own (partOf).
	writeOtherLibraries(text, found.others)
	writeOtherFindings(text, report, found.findings)
	writeList(text, "NOTES", "", readableNotes(notesWith(report.Notes, report.Verdicts)))
	writeList(text, "PROBLEMS", "This section lists what the scan could not do. The report may be incomplete there.", report.Problems)
}

// drawHosts draws what the subjects, and the finders that draw, have for one
// section of the report, among those of one place in it (subject.Placed: the
// order of the lists is not the order of the report, as the subjects are
// collected and judged in an order of their own). A subject that belongs in
// several sections (subject.Split) draws only its part of this one.
func drawHosts(text *document, report *hostreport.Report, section subject.Section, place subject.Place) {
	verdicts := orNotJudged(report.Verdicts)
	for _, s := range text.subjects.Hosts {
		if subject.PlaceOf(s) != place || !slices.Contains(subject.SectionsOf(s), section) || !s.Present(report) {
			continue
		}
		if split, ok := s.(subject.Split); ok {
			split.DrawIn(section, report, verdicts, report.PQReadiness, drawing{text})
			continue
		}
		s.Draw(report, verdicts, report.PQReadiness, drawing{text})
	}
	for _, finder := range text.subjects.Finders { // drawn whether or not anything was found
		if drawn, ok := finder.(subject.Drawn); ok && subject.PlaceOf(finder) == place && slices.Contains(subject.SectionsOf(finder), section) {
			drawn.Draw(report, verdicts, report.PQReadiness, drawing{text})
		}
	}
}

// writeOtherFindings lists the non-compliant findings that no other
// section shows with its verdict. Almost every finding is beside what it
// judges (a row's COMPLIANCE column, a host key, a root, a certificate), and
// listing them again here only repeated them (the user's choice,
// 2026-12-11), so the section is written only when something is left: a
// kind of finding added later, until its section shows it. The full list
// is in the JSON report and the readiness report made by clavesight report.
// NOT COVERED BY POLICY follows in the same way. tabled names the findings the
// software tables show.
func writeOtherFindings(text *document, report *hostreport.Report, tabled []string) {
	other := func(lines []string) []string {
		kept := []string{}
		for _, line := range withoutTabled(lines, tabled) {
			if !shownInItsSection(text.subjects, line) {
				kept = append(kept, line)
			}
		}
		return kept
	}
	verdicts := orNotJudged(report.Verdicts)
	writeList(text, "OTHER NON-COMPLIANT FINDINGS", "Non-compliant items not shown in the sections above.", other(verdicts.NonCompliant))
	writeList(text, "COULD NOT BE JUDGED", "Items whose verdict depends on something the scan could not find out.", other(verdicts.NotJudged))
	writeList(text, "NOT COVERED BY POLICY", "This section lists the items that the policy has no rule for, so they are neither compliant nor non-compliant.", other(verdicts.NotCovered))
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
	heading(text, "WHAT WAS SEARCHED")
	explain(text, "This section shows where the scan looked for cryptography on this machine's disks.")
	notRead := fmt.Sprintf("%d folders, %d archives", d.FoldersNotRead, d.ArchivesNotRead)
	if len(d.NotReadExamples) > 0 {
		notRead += " (the JSON report names the first " + strconv.Itoa(len(d.NotReadExamples)) + " folders)"
	}
	table(text, 2, [][]string{
		{"Searched:", fmt.Sprintf("%s (%d folders, %d files, in %.1f seconds)", strings.Join(d.Started, ", "), d.Folders, d.Files, d.Seconds)},
		{"Ignored:", noneIfEmpty(popupList(text, strconv.Itoa(len(d.Skipped))+" folders left out", d.Skipped, false, skippedText(d.Skipped)))},
		{"Not readable:", notRead},
	})
}

// moreCopies is "1 more copy" or "3 more copies".
func moreCopies(n int) string { return plural(n, "more copy", "more copies") }

// plural is "1 name" or "3 names", with the plural given.
func plural(n int, one, several string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + several
}

// placeText is a part's path, with its container or image and any copies.
// A web page has a button after the path that opens the copies' paths.
func placeText(text *document, part hostreport.PartGroup) string {
	more := part.Copies()
	if text.html && len(part.Others) > 0 {
		more = " " + popupList(text, moreCopies(len(part.Others)), part.Others, true, "")
		if part.OtherNames > 0 {
			more += " (and " + plural(part.OtherNames, "more name", "more names") + ")"
		}
	}
	path := part.Path + more
	if part.In != "" {
		path = "[" + part.In + "] " + path
	}
	return path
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

// cacheSuffix ends the reason of every folder the disk search left out as a
// cache (see disksearch.cacheReason).
const cacheSuffix = ": --include-caches searches it)"

// skippedText lists the folders left out of the disk search. Caches can be
// dozens on a Windows machine (one temporary folder per user), so they are
// counted, not named: the JSON report names each one.
func skippedText(skipped []string) string {
	others, caches := []string{}, []string{}
	for _, folder := range skipped {
		if strings.HasSuffix(folder, cacheSuffix) {
			caches = append(caches, folder)
		} else {
			others = append(others, folder)
		}
	}
	if len(caches) == 1 {
		others = append(others, caches...) // one is worth naming
	} else if len(caches) > 1 {
		others = append(others, fmt.Sprintf("%d caches (`--include-caches` searches them)", len(caches)))
	}
	return strings.Join(others, "; ")
}
