package main

// Where a scan's results go. Every scan adds its results to a results file
// (clavesight.jsonl in the current folder unless -save says otherwise), and
// prints either a short summary or, with -report, the full report. The
// results file is the main output; the report is one way of reading it.

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/subject/list"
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

// saves says whether results are kept anywhere.
func (d destination) saves() bool { return d.path != "" || d.stdout }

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
		fmt.Fprintf(os.Stderr, "error: could not save to %s: %v\n", d.name(), err)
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
		return os.Stderr
	}
	return os.Stdout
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

// writeBrief writes the summary of one scan: its name, and the two summary
// lines of its report in full.
func writeBrief(w io.Writer, name string, b output.Brief) {
	what := name
	if b.Service != "" {
		what += " (" + b.Service + ")"
	}
	fmt.Fprintln(w, what)
	fmt.Fprintln(w, "  Harvest now, decrypt later:", b.Harvest)
	fmt.Fprintln(w, "  Post-quantum status:       ", b.Status)
}

// subjectsForBrief is the set of protocols the summaries are worked out with.
var subjectsForBrief = list.All()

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
	read := "clavesight -from " + d.path
	if site != "" {
		read += " -site " + site
	}
	if one != "" {
		read += " -target " + one
	}
	fmt.Fprintf(w, "\nSaved to %s. To read the full report: %s -report text\n", d.path, read)
}

// clientsSeen is what listening mode remembers of its clients, to say at the
// end how to read them again.
type clientsSeen struct {
	address  string            // the first client's
	protocol map[string]string // each address's first protocol
	several  bool              // there was more than one address
	mixed    bool              // one address had clients of two protocols
}

func (c *clientsSeen) add(address, protocol string) {
	if c.protocol == nil {
		c.address, c.protocol = address, map[string]string{}
	}
	if first, found := c.protocol[address]; !found {
		c.protocol[address] = protocol
	} else if first != protocol {
		c.mixed = true
	}
	c.several = c.several || address != c.address
}

// afterListen is afterScan for listening mode. Without -target, -from gives
// the readiness report, not a client's own, so the hint names one. -target
// takes only an address, so it cannot tell apart two protocols from one.
func (d destination) afterListen(w io.Writer, saved int, seen clientsSeen, site string) {
	if saved == 0 || d.stdout || d.path == "" {
		d.afterScan(w, saved, "", site)
		return
	}
	read := "clavesight -from " + d.path
	if site != "" {
		read += " -site " + site
	}
	what, target := "one client's full report", seen.address
	switch {
	case seen.mixed:
		what, target = "the readiness of each client", ""
	case seen.several:
		target = "ADDRESS"
	}
	if target != "" {
		read += " -target " + target
	}
	fmt.Fprintf(w, "\nSaved to %s. To read %s: %s -report text\n", d.path, what, read)
}
