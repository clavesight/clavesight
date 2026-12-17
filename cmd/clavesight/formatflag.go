package main

// The -report option, which says how a report is printed. "clavesight net"
// and "clavesight host" both use it, so its values are defined here once.

import (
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

// chooseFormat gives the format asked for with -report (text if typed is
// empty), checking that it is one of allowed. what names the kind of report
// in a mistake's message, such as "a scan or -listen".
func chooseFormat(typed, what string, allowed []string) (string, error) {
	// Capitals are allowed ("-report JSON"), as format names are often
	// written that way.
	chosen := strings.ToLower(typed)
	if chosen == "" {
		return formatText, nil
	}
	if !slices.Contains(allowed, chosen) {
		message := fmt.Sprintf("-report %s cannot be used for %s: choose -report %s", typed, what, orList(allowed))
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
