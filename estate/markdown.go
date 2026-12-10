package estate

// This file lays the report out as Markdown, worst first, to paste into a
// ticket, a wiki or a pull request. It has the same content as the text
// report (text.go), so the two always agree: it even reuses the text
// report's cut-down lists of certificates and Go programs.
//
// Names and banners come from the machines scanned, so every piece of them
// goes through mdEscape before it is written. Markdown can carry links,
// images and raw HTML, and a hostile name must not be able to use them.

import (
	"fmt"
	"io"
	"strings"
)

// mdEscaper puts a backslash before each character that Markdown could
// otherwise act on: emphasis (* _ ~), code (`), links and images ([ ] !),
// raw HTML and autolinks (< >), tables (|), headings (#) and entities (&).
// The backslash itself is escaped first. Dots, dashes, colons and brackets
// that do nothing in the middle of a line are left alone, so addresses such
// as 10.0.0.1:443 stay readable in the raw file.
var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "~", `\~`,
	"[", `\[`, "]", `\]`, "!", `\!`, "<", `\<`, ">", `\>`,
	"|", `\|`, "#", `\#`, "&", `\&`,
)

// mdEscape makes untrusted text safe to put in a Markdown line. printable
// first turns control characters (including line breaks) into spaces, so
// the text cannot start a new line of its own, for example a heading.
func mdEscape(text string) string {
	return mdEscaper.Replace(printable(text))
}

// WriteMarkdown writes the report as Markdown.
func WriteMarkdown(w io.Writer, report *Report) error {
	out := &strings.Builder{}
	fmt.Fprintf(out, "# Post-quantum readiness\n\nFrom %s, made %s.\n\n", mdEscape(report.Source), report.Made.Format("2006-01-02 15:04 UTC"))
	fmt.Fprint(out, "Ready means post-quantum key exchange can be used. Certificates and signatures are not considered in the answers: a machine's certificates are listed under it for information.\n\n")

	fmt.Fprintln(out, "| | not ready | partly | unknown | ready | total |")
	fmt.Fprintln(out, "|---|---:|---:|---:|---:|---:|")
	row := func(name string, items []Item) {
		c := CountItems(items)
		fmt.Fprintf(out, "| %s | %d | %d | %d | %d | %d |\n", name, c.No, c.Partly, c.Unknown, c.Yes, c.Total)
	}
	row("Servers", report.Servers)
	row("Machines", report.Machines)
	row("Clients", report.Clients)
	if len(report.Images) > 0 {
		row("Images", report.Images)
	}
	if none := CountItems(report.Machines).None; none > 0 {
		fmt.Fprintf(out, "\n(%d machine(s) had no TLS or SSH software found.)\n", none)
	}

	writeMarkdownItems(out, "Servers", report.Servers)
	if len(report.Servers) == 0 {
		fmt.Fprintln(out, "None in the results file.")
	}
	writeMarkdownItems(out, "Machines", report.Machines)
	if len(report.Machines) == 0 {
		fmt.Fprintln(out, "None in the results file: run `clavesight host -output ...` on each machine to see why servers are not ready.")
	}
	if len(report.Images) > 0 {
		writeMarkdownItems(out, "Container images", report.Images)
	}
	if len(report.Clients) > 0 {
		writeMarkdownItems(out, "Clients", report.Clients)
	}
	if len(report.NotScanned) > 0 {
		fmt.Fprint(out, "\n## Not scanned (the latest attempt failed)\n\n")
		for _, target := range report.NotScanned {
			fmt.Fprintln(out, "- "+mdEscape(target))
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// writeMarkdownItems writes one section: a bullet for each item, with its
// details as bullets under it.
func writeMarkdownItems(out *strings.Builder, title string, items []Item) {
	fmt.Fprintf(out, "\n## %s\n\n", title)
	for _, item := range items {
		fmt.Fprintf(out, "- **%s** %s", words[item.Answer], mdEscape(item.Name))
		if item.Service != "" {
			fmt.Fprintf(out, " [%s]", mdEscape(item.Service))
		}
		fmt.Fprintln(out)
		line := func(format string, args ...any) {
			fmt.Fprintln(out, "  - "+mdEscape(fmt.Sprintf(format, args...)))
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
				fmt.Fprintln(out, "    - "+mdEscape(certificate))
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
