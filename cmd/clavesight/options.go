package main

// The options that several commands have: how a report is printed and judged,
// and where results are saved.

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/clavesight/clavesight/internal/judge/policy"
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
	formatTyped string // --format as typed, "" if not given
	format      string // the format chosen, set by check
	compact     bool
	policyFile  string
}

// addTo declares the options. formats describes --format for this command.
func (p *printOptions) addTo(flags *pflag.FlagSet, formats string) {
	flags.StringVar(&p.formatTyped, "format", "", formats)
	flags.BoolVar(&p.compact, "compact", false, "with --format json or cbom, print the JSON on one line")
	flags.StringVar(&p.policyFile, "policy", "", "judge with the security policy in this `FILE`, not the built-in one")
}

// check chooses the format, one of allowed, and refuses --compact where it
// would do nothing. what names the report in a mistake's message.
func (p *printOptions) check(what string, allowed []string) error {
	format, err := chooseFormat(p.formatTyped, what, allowed)
	if err != nil {
		return err
	}
	p.format = format
	if p.compact && format != formatJSON && format != formatCBOM {
		return errors.New("--compact only changes --format json and --format cbom; add one of them")
	}
	return nil
}

// wanted says that a full report was asked for.
func (p *printOptions) wanted() bool { return p.formatTyped != "" }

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
		return dest, fmt.Errorf("--save - writes the results to standard output, so no report can be printed there too: save to a file, or leave out --format")
	}
	// Find a file that cannot be written now, not after a scan that may
	// take minutes.
	return dest, dest.check()
}
