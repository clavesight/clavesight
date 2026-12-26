package sysconfig

// Variables in an OpenSSL configuration file:
//
//	mine = X25519MLKEM768:X25519
//	[tls]
//	Groups = $mine
//
// They can be written $mine, ${mine} and $(mine), and $section::mine for one of another
// section. Tried with OpenSSL 3.5.5 on 2026-12-26:
//
//   - a variable stands for what it was set to above the line, whatever comes later;
//   - it is looked for in the line's own section, and then in the default one;
//   - in quotes it is not a variable;
//   - $ENV::NAME is from the environment of each program, which the file does not say;
//   - with one that is not set, OpenSSL does not use the file at all.

import (
	"regexp"
	"strings"
)

// opensslVariable matches a variable: its section with "::", if any, and its name. A
// variable in brackets has them in the first or the second pair of groups.
var opensslVariable = regexp.MustCompile(`\$(?:\{(?:(\w+)::)?(\w+)\}|\((?:(\w+)::)?(\w+)\)|(?:(\w+)::)?(\w+))`)

// expand gives a value with its variables replaced. If one of them is not known, the value
// is as written, and what reads it can tell by the "$".
func (r *openSSLReader) expand(value string) string {
	if !strings.Contains(value, "$") || strings.ContainsAny(value, `"'\`) {
		return value
	}
	known := true
	expanded := opensslVariable.ReplaceAllStringFunc(value, func(written string) string {
		if r.dollarInNames && !strings.ContainsAny(written, "{(") {
			return written
		}
		m := opensslVariable.FindStringSubmatch(written)
		text, set := r.variable(m[1]+m[3]+m[5], m[2]+m[4]+m[6])
		known = known && set
		return text
	})
	if !known || len(expanded) > maxOpenSSLValue {
		return value
	}
	return expanded
}

// maxOpenSSLValue stops values that double in length with every line. OpenSSL's own limit
// is of the same size.
const maxOpenSSLValue = 1 << 16

// variable gives what a variable is set to so far. section is "" for the line's own.
func (r *openSSLReader) variable(section, name string) (value string, set bool) {
	if section == "" {
		section = r.section
	}
	if section == "ENV" {
		return "", false
	}
	for _, in := range []string{section, "default", ""} { // "" is the start, the default section too
		if value, set := r.sections[in][name]; set {
			return value.text, true
		}
	}
	return "", false
}
