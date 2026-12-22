package main

// Where a scan's results go. Every scan adds its results to a results file
// (clavesight.jsonl in the current folder unless --save says otherwise), and
// prints either a short summary or, with --format, the full report. The
// results file is the main output; the report is one way of reading it.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/util/privatefile"
)

// The results file used when --save is not given, and the value of --save
// that means standard output.
const (
	defaultSaveFile = "clavesight.jsonl"
	saveToStdout    = "-"
)

// destination is where a scan's records go: a results file, standard
// output (as JSON Lines) or nowhere.
type destination struct {
	path   string // the results file, if there is one
	stdout bool   // records go to standard output
}

// check finds a results file that cannot be written now, not after a scan
// that may take minutes. The message offers the two ways out.
func (d destination) check() error {
	if d.path == "" {
		return nil
	}
	if err := results.CheckWritable(d.path); err != nil {
		return fmt.Errorf("cannot write to %s: %v (name another file with --save FILE, or use --no-save to keep nothing)", d.path, err)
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
	return fmt.Sprintf("%s: harvest now, decrypt later %s; overall %s", what, verdictWord(b.Harvest), verdictWord(b.Status))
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
// one is the name that --name takes for the single result of the scan, or
// "" when there were several results (or none). site is --site, if given.
// full says that the full report has been printed already.
func (d destination) afterScan(w io.Writer, saved int, one, site string, full bool) {
	if saved == 0 {
		return
	}
	// The short summary lists weaknesses too, and is as easily pasted into a
	// message as a report is, so it has the warning, once, however many
	// scans it summarises.
	if line := output.WarningLine(); line != "" && !full {
		fmt.Fprintf(w, "\n%s\n", line)
	}
	switch {
	case d.stdout:
		return
	case d.path == "":
		if full {
			return // there is nothing more to read, and nowhere to read it
		}
		fmt.Fprintln(w, "\nNothing was saved (--no-save). To see the full report, scan again with --full.")
		return
	}
	read := command() + " report"
	if d.path != defaultSaveFile {
		read += " " + quoted(d.path)
	}
	// A results file that was there before may be root's, so that reading it
	// needs sudo or doas again.
	if elevation := privatefile.ElevationFor(d.path); elevation != "" {
		read = elevation + " " + read
	}
	if site != "" {
		read += " --site " + quoted(site)
	}
	// Named even when it is the only result: the file keeps growing.
	what := "To compare them"
	if one != "" {
		read += " --name " + quoted(one)
		what = "To read the full report"
	}
	fmt.Fprintf(w, "\nSaved to %s. %s:\n  %s\nor, as a web page:\n  %s --format html\n", d.path, what, read, read)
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
