package main

// The options that several commands have: how a report is printed and judged,
// and where results are saved.

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/output"
)

// hide leaves an option working but out of the help.
func hide(f *pflag.Flag) { f.Hidden = true }

// newFlags gives a command's options, listed in help in the order they are
// added.
func newFlags(command *cobra.Command) *pflag.FlagSet {
	flags := command.Flags()
	flags.SortFlags = false
	return flags
}

// printOptions say how a report is printed and judged.
type printOptions struct {
	full        bool   // --full
	formatTyped string // --format as typed, "" if not given
	format      string // the format chosen, set by check
	compact     bool
	policyFile  string
	noWarning   bool // --no-warning
	noRandom    bool // --no-random-warning
}

// addTo declares the options. full and formats describe --full and --format
// for this command.
func (p *printOptions) addTo(flags *pflag.FlagSet, full, formats string) {
	flags.BoolVar(&p.full, "full", false, full)
	flags.StringVar(&p.formatTyped, "format", "", formats)
	flags.BoolVar(&p.compact, "compact", false, "with --format json or cbom, print the JSON on one line")
	flags.BoolVar(&p.noWarning, "no-warning", false, "with --format html, leave out the warning to share the report with care")
	flags.BoolVar(&p.noRandom, "no-random-warning", false, "with --format html, always show the usual warning, not a random one")
	flags.StringVar(&p.policyFile, "policy", "", "judge with the security policy in this `FILE`, not the built-in one")
}

// check chooses the format, one of allowed, and refuses --compact where it
// would do nothing and --full where the format cannot hold it. what names the report in a mistake's message.
func (p *printOptions) check(what string, allowed []string) error {
	format, err := chooseFormat(p.formatTyped, what, allowed)
	if err != nil {
		return err
	}
	p.format = format
	if p.full && format == formatCSV {
		return errors.New("--full gives the full reports, which cannot be CSV; use another --format")
	}
	if p.compact && format != formatJSON && format != formatCBOM {
		return errors.New("--compact only changes --format json and --format cbom; add one of them")
	}
	if (p.noWarning || p.noRandom) && format != formatHTML {
		return errors.New("--no-warning and --no-random-warning only change --format html; add it")
	}
	if p.noWarning && p.noRandom {
		return errors.New("--no-warning leaves the warning out, so --no-random-warning has nothing to change; give one of them")
	}
	switch {
	case p.noWarning:
		output.SetWarning(output.WarningNone)
	case p.noRandom:
		output.SetWarning(output.WarningFixed)
	}
	return nil
}

// What scan, listen and host say of --full and --format in their help.
const (
	fullHelp   = "print the full report, not only the summary"
	formatHelp = "the report's `FORMAT`: text, json, markdown, html or cbom (any but text gives the full report)"
)

// wanted says that a scan's full report was asked for: with --full, or by
// naming a format other than text, as those hold whole reports. "--format
// text" alone changes nothing.
func (p *printOptions) wanted() bool {
	return p.full || (p.formatTyped != "" && p.format != formatText)
}

// loadPolicy gives the policy to judge with: the file named by --policy, or
// the built-in one if none was.
func (p *printOptions) loadPolicy() (*policy.Policy, error) {
	if p.policyFile == "" {
		return policy.Default(subjects), nil
	}
	loaded, err := policy.Load(p.policyFile, subjects)
	if err != nil {
		return nil, err
	}
	printPolicyWarnings(loaded)
	return loaded, nil
}

// saveOptions say where a scan's results go, and how they are labelled.
type saveOptions struct {
	path          string
	nothing       bool // --no-save
	site, machine string
}

// addTo declares the options. site and machine describe --site and --machine,
// which mean a little different things to each command.
func (s *saveOptions) addTo(flags *pflag.FlagSet, site, machine string) {
	flags.StringVar(&s.path, "save", defaultSaveFile, "add the results to this `FILE` (JSON Lines); - writes them to standard output instead")
	flags.BoolVar(&s.nothing, "no-save", false, "save nothing")
	flags.StringVar(&s.site, "site", "", site)
	flags.StringVar(&s.machine, "machine", "", machine)
}

// destination reads --save and --no-save. report says that a full report is
// to be printed, and saveTyped that --save was given.
func (s *saveOptions) destination(report, saveTyped bool) (destination, error) {
	var dest destination
	switch {
	case s.nothing && saveTyped:
		return dest, errors.New("--save and --no-save cannot both be given")
	case s.nothing:
	case s.path == "":
		return dest, errors.New("--save needs a file name, or - for standard output")
	case s.path == "none":
		// Almost certainly meant as "save nothing": a file called
		// "none" holding the results would be a surprise.
		return dest, errors.New("to save nothing, use --no-save (for a file called none, give --save ./none)")
	case s.path == saveToStdout:
		dest.stdout = true
	default:
		dest.path = s.path
	}
	if report && dest.stdout {
		return dest, fmt.Errorf("--save - writes the results to standard output, so no report can be printed there too: save to a file, or leave out --full and --format")
	}
	// Find a file that cannot be written now, not after a scan that may
	// take minutes.
	return dest, dest.check()
}
