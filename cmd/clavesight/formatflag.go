package main

// The -format option, which says how a report is printed, and -save, which
// adds it to a results file. "clavesight net" and "clavesight host" both
// use them, so they are defined here once.
//
// -format replaced one option per format (-json, -cbom, -markdown, -html,
// -csv), and -save replaced -output, which read like a choice of output
// beside -format. The old options still work, with a warning naming the
// new one, so scripts written for them do not break at once; they will be
// removed in a later release.

import (
	"flag"
	"fmt"
	"slices"
	"strings"
)

// The report formats.
const (
	formatText     = "text"
	formatJSON     = "json"
	formatMarkdown = "markdown"
	formatHTML     = "html"
	formatCBOM     = "cbom"
	formatCSV      = "csv" // the readiness report (-from) only
)

// The formats each kind of report can be printed in, in the order the help
// and the error messages list them.
var (
	scanFormats      = []string{formatText, formatJSON, formatMarkdown, formatHTML, formatCBOM}
	readinessFormats = []string{formatText, formatJSON, formatMarkdown, formatHTML, formatCBOM, formatCSV}
)

// The options -format replaced, each named after its format: those the
// network scan had, and those "clavesight host" had (no -csv, as it has no
// readiness report). Each keeps only the ones it had.
var (
	netOldFlags  = []string{formatJSON, formatCBOM, formatMarkdown, formatHTML, formatCSV}
	hostOldFlags = []string{formatJSON, formatCBOM, formatMarkdown, formatHTML}
)

// formatFlags holds what was typed about the format: -format, and any of
// the old options.
type formatFlags struct {
	format   string           // -format, "" if not given
	oldNames []string         // the old options this command has, in order
	old      map[string]*bool // -json, -cbom, ... by format
}

// addFormatFlags defines -format, and the old options named in oldNames, on
// flags. help is -format's description.
func addFormatFlags(flags *flag.FlagSet, help string, oldNames []string) *formatFlags {
	f := &formatFlags{oldNames: oldNames, old: map[string]*bool{}}
	flags.StringVar(&f.format, "format", "", help)
	for _, name := range oldNames {
		f.old[name] = flags.Bool(name, false, "the same as -format "+name+" (an older spelling, which will be removed)")
	}
	return f
}

// typed lists the old options that were typed, in a fixed order.
func (f *formatFlags) typed() []string {
	names := []string{}
	for _, name := range f.oldNames {
		if *f.old[name] {
			names = append(names, name)
		}
	}
	return names
}

// given says whether any format was asked for, with -format or an old
// option.
func (f *formatFlags) given() bool {
	return f.format != "" || len(f.typed()) > 0
}

// warnings has a line for each old option typed, saying what to use
// instead. They are printed once the command line has passed its checks,
// so a mistake is not buried under them.
func (f *formatFlags) warnings() []string {
	lines := []string{}
	for _, name := range f.typed() {
		lines = append(lines, fmt.Sprintf("-%s is now -format %s; -%s still works for now, but will be removed in a later release", name, name, name))
	}
	return lines
}

// choose gives the one format asked for (text if none was), checking that
// it is one of allowed. what names the kind of report in a mistake's
// message, such as "a scan or -listen".
func (f *formatFlags) choose(what string, allowed []string) (string, error) {
	old := f.typed()
	if len(old) > 1 {
		return "", fmt.Errorf("choose one format, not several (-%s): use -format", strings.Join(old, " and -"))
	}
	// Capitals are allowed ("-format JSON"), as format names are often
	// written that way.
	chosen, typed := strings.ToLower(f.format), "-format "+f.format
	if len(old) == 1 {
		if chosen != "" && chosen != old[0] {
			return "", fmt.Errorf("-format %s and -%s ask for different formats: give -format only", f.format, old[0])
		}
		chosen, typed = old[0], "-"+old[0]
	}
	if chosen == "" {
		return formatText, nil
	}
	if !slices.Contains(allowed, chosen) {
		message := fmt.Sprintf("%s cannot be used for %s: choose -format %s", typed, what, orList(allowed))
		if chosen == formatCSV {
			message += " (csv is for the readiness report, -from)"
		}
		return "", fmt.Errorf("%s", message)
	}
	return chosen, nil
}

// orList joins choices as "a, b or c".
func orList(choices []string) string {
	if len(choices) < 2 {
		return strings.Join(choices, "")
	}
	return strings.Join(choices[:len(choices)-1], ", ") + " or " + choices[len(choices)-1]
}

// saveFlags holds -save, and -output, its older name.
type saveFlags struct {
	save, output string
}

// addSaveFlags defines -save and -output on flags. help is -save's
// description.
func addSaveFlags(flags *flag.FlagSet, help string) *saveFlags {
	s := &saveFlags{}
	flags.StringVar(&s.save, "save", "", help)
	flags.StringVar(&s.output, "output", "", "the same as -save (an older name, which will be removed)")
	return s
}

// path gives the results file to add to ("" for none), and a warning if it
// was given with -output. Both names with different files is a mistake.
func (s *saveFlags) path() (path, warning string, err error) {
	if s.output == "" {
		return s.save, "", nil
	}
	if s.save != "" && s.save != s.output {
		return "", "", fmt.Errorf("-save %s and -output %s name different files: give -save only", s.save, s.output)
	}
	return s.output, "-output is now -save; -output still works for now, but will be removed in a later release", nil
}
