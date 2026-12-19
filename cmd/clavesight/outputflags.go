package main

// Where a scan's results go. Every scan adds its results to a results file
// (clavesight.jsonl in the current folder unless -save says otherwise), and
// prints either a short summary or, with -report, the full report. The
// results file is the main output; the report is one way of reading it.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/render/output"
)

// The values of -save that are not file names, and the file used when -save
// is not given.
const (
	defaultSaveFile = "clavesight.jsonl"
	saveNothing     = "none"
	saveToStdout    = "-"
)

// destination is where a scan's records go: a results file, standard
// output (as JSON Lines) or nowhere.
type destination struct {
	path   string // the results file, if there is one
	stdout bool   // records go to standard output
}

// chooseDestination reads -save. typed is its value and given says whether
// it was typed at all: when it was not, scans save to defaultSaveFile.
func chooseDestination(typed string, given bool) destination {
	switch {
	case !given:
		return destination{path: defaultSaveFile}
	case typed == saveNothing:
		return destination{}
	case typed == saveToStdout:
		return destination{stdout: true}
	}
	return destination{path: typed}
}

// check finds a results file that cannot be written now, not after a scan
// that may take minutes. The message offers the two ways out.
func (d destination) check() error {
	if d.path == "" {
		return nil
	}
	if err := results.CheckWritable(d.path); err != nil {
		return fmt.Errorf("cannot write to %s: %v (name another file with -save PATH, or use -save none to keep nothing)", d.path, err)
	}
	return nil
}

// save adds a record to the results file, or writes it to standard output.
// A failure is reported straight away, because results would otherwise be
// lost.
func (d destination) save(record results.Record) error {
	var err error
	switch {
	case d.stdout:
		err = results.WriteLine(os.Stdout, record)
	case d.path != "":
		err = results.Append(d.path, record)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: could not save to %s: %v\n", d.name(), err)
	}
	return err
}

// name says where the records go, for messages.
func (d destination) name() string {
	if d.stdout {
		return "standard output"
	}
	return d.path
}

// messages is where the summary and the notes about the scan go: standard
// output, except when the results themselves use it.
func (d destination) messages() io.Writer {
	if d.stdout {
		return stderr
	}
	return stdout
}

// checkReportAndSave stops a command line that asks for both a report and
// the results on standard output, which would mix the two.
func checkReportAndSave(report bool, d destination) error {
	if report && d.stdout {
		return fmt.Errorf("-save - writes the results to standard output, so it cannot be used with -report; save to a file, or leave out -report")
	}
	return nil
}

// checkRetiredFlags gives a clear error for -format, which -report
// replaced, instead of the flag package's "flag provided but not defined".
func checkRetiredFlags(args []string) error {
	for _, arg := range args {
		if arg == "--" {
			return nil
		}
		name := strings.TrimLeft(arg, "-")
		name, _, _ = strings.Cut(name, "=")
		if strings.HasPrefix(arg, "-") && name == "format" {
			return fmt.Errorf("-format is now called -report (for example -report html); the formats are the same")
		}
	}
	return nil
}

// verdictWord gives a summary line's verdict without its reason.
func verdictWord(line string) string {
	word, _, _ := strings.Cut(line, " (")
	return word
}

// briefLine is one line about a scan: its name and the verdicts, for a
// list of many.
func briefLine(name string, b output.Brief) string {
	what := name
	if b.Service != "" {
		what += " (" + b.Service + ")"
	}
	return fmt.Sprintf("%s: harvest now, decrypt later %s; post-quantum status %s", what, verdictWord(b.Harvest), verdictWord(b.Status))
}

// writeBrief writes the summary of one scan: its name, and the summary lines
// of its report in full.
func writeBrief(w io.Writer, name string, b output.Brief) {
	what := name
	if b.Service != "" {
		what += " (" + b.Service + ")"
	}
	fmt.Fprintln(w, what)
	line := func(label, value string) {
		fmt.Fprintf(w, "  %-27s %s\n", label+":", value)
	}
	line("Harvest now, decrypt later", b.Harvest)
	if b.Certificate != "" {
		line(b.CertificateLabel, b.Certificate)
	}
	line("Overall", b.Status)
}

// asClient marks a summary as a client's, so that its heading cannot be
// taken for a server's: "TLS client", or "TLS client (after SMTP STARTTLS)".
func asClient(b output.Brief) output.Brief {
	protocol, rest, more := strings.Cut(b.Service, " (")
	b.Service = strings.TrimSpace(protocol + " client")
	if more {
		b.Service += " (" + rest
	}
	return b
}

// afterScan tells the reader where the results are and how to read them.
// one is the name that -target takes for the single result of the scan, or
// "" when there were several results (or none). site is -site, if given.
func (d destination) afterScan(w io.Writer, saved int, one, site string) {
	if saved == 0 {
		return
	}
	switch {
	case d.stdout:
		return
	case d.path == "":
		fmt.Fprintln(w, "\nNothing was saved (-save none). To see the full report, scan again with -report text.")
		return
	}
	read := command() + " -from " + quoted(d.path)
	// A results file made under sudo belongs to root, so reading it needs
	// sudo too.
	if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		read = "sudo " + read
	}
	if site != "" {
		read += " -site " + quoted(site)
	}
	if one != "" {
		read += " -target " + quoted(one)
	}
	fmt.Fprintf(w, "\nSaved to %s. To read the full report:\n  %s -report text\nor, as a web page:\n  %s -report html\n", d.path, read, read)
}

// command is how to run Clavesight again, as it was run this time, so that a
// hint can be copied: a downloaded file is "./clavesight-linux-amd64", say.
func command() string {
	name := os.Args[0]
	if name == "" {
		return "clavesight"
	}
	// PowerShell gives the whole path of a program in the current folder.
	if folder, err := os.Getwd(); err == nil && filepath.Dir(name) == folder {
		name = "." + string(filepath.Separator) + filepath.Base(name)
	}
	return quoted(name)
}

// quoted puts quotation marks around a word of a command that has a space in
// it.
func quoted(word string) string {
	if strings.ContainsAny(word, " \t") {
		return `"` + word + `"`
	}
	return word
}
