package estate

// This file lays the report out as plain text, worst first.

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
)

// words are the headings shown for the answers.
var words = map[string]string{
	No:      "NOT READY",
	Partly:  "PARTLY",
	Unknown: "UNKNOWN",
	Yes:     "READY",
	None:    "NO TLS/SSH",
}

// WriteText writes the report as text.
func WriteText(w io.Writer, report *Report) error {
	out := &strings.Builder{}
	fmt.Fprintf(out, "POST-QUANTUM READINESS\n\nFrom %s, made %s.\n", report.Source, report.Made.Format("2006-01-02 15:04 UTC"))
	fmt.Fprint(out, "Ready means post-quantum key exchange can be used. Certificates and signatures are not considered in the answers: a machine's certificates are listed under it for information.\n\n")

	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "\tnot ready\tpartly\tunknown\tready\ttotal")
	row := func(name string, items []Item) {
		c := CountItems(items)
		fmt.Fprintf(table, "%s\t%d\t%d\t%d\t%d\t%d\n", name, c.No, c.Partly, c.Unknown, c.Yes, c.Total)
	}
	row("Servers", report.Servers)
	row("Machines", report.Machines)
	row("Clients", report.Clients)
	if len(report.Images) > 0 {
		row("Images", report.Images)
	}
	table.Flush()
	if none := CountItems(report.Machines).None; none > 0 {
		fmt.Fprintf(out, "(%d machine(s) had no TLS or SSH software found.)\n", none)
	}

	writeItems(out, "SERVERS", report.Servers)
	if len(report.Servers) == 0 {
		fmt.Fprintln(out, "None in the results file.")
	}
	writeItems(out, "MACHINES", report.Machines)
	if len(report.Machines) == 0 {
		fmt.Fprintln(out, "None in the results file: run \"clavesight host -output ...\" on each machine to see why servers are not ready.")
	}
	if len(report.Images) > 0 {
		writeItems(out, "CONTAINER IMAGES", report.Images)
	}
	if len(report.Clients) > 0 {
		writeItems(out, "CLIENTS", report.Clients)
	}
	if len(report.NotScanned) > 0 {
		fmt.Fprint(out, "\nNOT SCANNED (the latest attempt failed)\n\n")
		for _, target := range report.NotScanned {
			fmt.Fprintln(out, "  "+printable(target))
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// writeItems writes one section.
func writeItems(out *strings.Builder, title string, items []Item) {
	fmt.Fprintf(out, "\n%s\n", title)
	if len(items) > 0 {
		fmt.Fprintln(out)
	}
	for _, item := range items {
		fmt.Fprintf(out, "%-10s  %s", words[item.Answer], printable(item.Name))
		if item.Service != "" {
			fmt.Fprintf(out, "  [%s]", printable(item.Service))
		}
		fmt.Fprintln(out)
		line := func(format string, args ...any) {
			fmt.Fprintln(out, "            "+printable(fmt.Sprintf(format, args...)))
		}
		if item.TLS != "" {
			disk := ""
			if item.DataAtRest != "" {
				disk = ", data at rest: " + item.DataAtRest
			}
			line("TLS: %s, SSH: %s%s", item.TLS, item.SSH, disk)
		}
		if item.TPM != "" {
			line("%s", item.TPM)
		}
		for _, reason := range shortened(item.Reasons) {
			line("%s", reason)
		}
		if item.Certificates != "" {
			line("Certificates (information only): %s", item.Certificates)
			for _, certificate := range firstFew(item.CertificateLines, maxCertificateLines) {
				line("  %s", certificate)
			}
		}
		if item.RunsOn != "" {
			line("runs on %s (machine: %s)", item.RunsOn, strings.ToLower(words[item.RunsOnAnswer]))
		}
		if item.NotLinked != "" {
			line("machine not known: %s", item.NotLinked)
		}
		if len(item.Serves) > 0 {
			line("serves: %s", strings.Join(item.Serves, ", "))
		}
	}
}

// maxCertificateLines is how many of a machine's certificates the text
// lists; the CSV, web page and JSON list them all.
const maxCertificateLines = 5

// firstFew keeps the first few lines, and says how many were left out.
func firstFew(lines []string, most int) []string {
	if len(lines) <= most {
		return lines
	}
	kept := slices.Clone(lines[:most])
	return append(kept, fmt.Sprintf("... and %d more certificates (all are listed with -csv, -html or -json)", len(lines)-most))
}

// maxGoPrograms is how many of a machine's Go programs the text lists.
const maxGoPrograms = 3

// shortened leaves out all but the first few Go programs: a developer's
// machine can have dozens, which would bury everything else. The CSV, web
// page and JSON list them all.
func shortened(reasons []string) []string {
	kept := []string{}
	goPrograms, after := 0, 0 // after: where the note goes
	for _, reason := range reasons {
		if strings.HasPrefix(reason, "TLS: Go program ") {
			goPrograms++
			if goPrograms > maxGoPrograms {
				continue
			}
			after = len(kept) + 1
		}
		kept = append(kept, reason)
	}
	if more := goPrograms - maxGoPrograms; more > 0 {
		kept = slices.Insert(kept, after, fmt.Sprintf("... and %d more Go programs (all are listed with -csv, -html or -json)", more))
	}
	return kept
}

// printable replaces control characters. Names and banners come from the
// machines scanned, which must not be able to send codes to the terminal.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, text)
}
