package main

import (
	"errors"
	"flag"
)

// flagUse is what checkFlagUse needs to know about a command line: which
// flags were actually typed (not just left at their default), and the
// values of the ones that decide whether another flag has any effect.
type flagUse struct {
	given          map[string]bool // flags typed on the command line
	format         string          // the format chosen (formatflag.go)
	report         bool            // -report was typed
	listen, target bool            // -listen or -targets was given a value
	from           bool            // -from was given a value
}

// flagsGiven lists the flags typed on the command line, from a flag set
// that has been parsed.
func flagsGiven(flags *flag.FlagSet) map[string]bool {
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	return given
}

// checkFlagUse reports a flag that was typed but would do nothing, as a
// mistake on the command line: someone who types -compact on a text report
// expects something to happen, and silence would hide that it did not.
func checkFlagUse(use flagUse) error {
	switch {
	case use.given["compact"] && (!use.report || (use.format != formatJSON && use.format != formatCBOM)):
		return errors.New("-compact only changes -report json and -report cbom; add one of them")
	case use.given["count"] && !use.listen:
		return errors.New("-count is used with -listen only")
	case use.given["target"] && !use.from:
		return errors.New("-target is used with -from only (to scan a list of servers, use -targets)")
	case use.given["parallel"] && !use.target:
		return errors.New("-parallel is used with -targets only")
	}
	return nil
}
