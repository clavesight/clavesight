package servicesettings

// Postfix. Its key exchange groups are two lists, one for elliptic curves
// and one for finite-field groups, shared by the server that receives mail
// and the client that sends it. What it can be told depends on its version:
//
//   - 3.10 and later take any group OpenSSL has;
//   - earlier releases take elliptic curves only, so naming ML-KEM does
//     nothing;
//   - from 3.6.17, 3.7.13, 3.8.8 and 3.9.2 both lists can be set empty, which
//     leaves the choice to OpenSSL;
//   - its own lists, for a setting that is not there, have ML-KEM in 3.11 and not
//     in 3.10 (tried with 3.10.6 on Ubuntu and 3.11.7 on FreeBSD).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var postfix = service{
	names:       []string{servicereport.Postfix},
	restriction: postfixRestriction,
	versions: func(s servicereport.Setting) []string {
		if strings.HasSuffix(s.Name, "_protocols") {
			return postfixNamed(s.Value)
		}
		return nil
	},
}

// PostfixVersion gives the minor and patch numbers of a 3.x version. A
// snapshot has patch 0.
func PostfixVersion(version string) (minor, patch int, known bool) {
	numbers, ok := vercmp.Parse(version)
	if !ok || len(numbers) < 2 || numbers[0] != 3 {
		return 0, 0, false
	}
	if len(numbers) > 2 {
		patch = numbers[2]
	}
	return numbers[1], patch, true
}

// emptyListsWork says whether setting both lists empty leaves the choice to
// OpenSSL in this version.
func emptyListsWork(minor, patch int) bool {
	first := map[int]int{6: 17, 7: 13, 8: 8, 9: 2}
	needed, listed := first[minor]
	return minor >= 10 || listed && patch >= needed
}

// postfixRestriction is restriction for Postfix's settings.
func postfixRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	if strings.Contains(s.Value, "$") {
		return "", ""
	}
	if strings.HasSuffix(s.Name, "_protocols") {
		if postfixLeavesTLS13(s.Value) {
			return "", ""
		}
		return noTLS13, "allow `TLSv1.3`, or remove the line"
	}
	minor, patch, known := PostfixVersion(s.Version)
	const setEmpty = "set `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` to nothing"
	const setList = "`tls_eecdh_auto_curves` to `X25519MLKEM768 X25519 prime256v1` (this needs OpenSSL 3.5 or later)"
	const addToIt = "add `X25519MLKEM768` to it (this needs OpenSSL 3.5 or later)"
	if s.Name == servicereport.PostfixFFDHE {
		switch {
		case s.Value == "" || !known || !emptyListsWork(minor, patch):
			return "", "" // the other list has the answer
		case minor >= 10:
			return noMLKEM + ", and the other list is empty", "set it to nothing too, or set " + setList
		}
		return noMLKEM + ", and the other list is empty", "set it to nothing too (ML-KEM also needs OpenSSL 3.5 or later)"
	}
	if s.Name != servicereport.PostfixCurves {
		return "", ""
	}
	switch {
	case !known:
		if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
			return noMLKEM, "remove the line, or add `X25519MLKEM768` to it (this needs Postfix 3.10 and OpenSSL 3.5, or later)"
		}
	case emptyListsWork(minor, patch) && s.Value == "": // servicereport.PostfixFFDHE has the answer
	case minor >= 10 && opensslrules.AllowsMLKEM(s.Value):
	case minor >= 10 && s.Default:
		return noMLKEM, "set " + setList
	case minor == 10: // its own list, without the line, is no better
		return noMLKEM, addToIt
	case minor > 10:
		return noMLKEM, "remove the line, or " + addToIt
	case emptyListsWork(minor, patch):
		return "allows no ML-KEM group, and Postfix before 3.10 cannot be given one by name", setEmpty
	default:
		return "allows no ML-KEM group, and this Postfix cannot be given one",
			"upgrade to Postfix 3.11 or later, or to 3.8.8 or later and " + setEmpty + " (ML-KEM also needs OpenSSL 3.5 or later)"
	}
	return "", ""
}

// postfixWords splits a protocols setting into its words.
func postfixWords(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ':' || r == ',' })
}

// postfixNumbers are the versions' numbers, which can stand for their names
// after ">=" and "<=".
var postfixNumbers = map[string]string{"0300": "SSLv3", "0301": "TLSv1", "0302": "TLSv1.1",
	"0303": "TLSv1.2", "0304": "TLSv1.3"}

// postfixBound is the version that a word starting with ">=" or "<=" names.
func postfixBound(version string) string {
	if name, known := postfixNumbers[version]; known {
		return name
	}
	return version
}

// postfixNamed lists the versions a protocols setting names as allowed:
// "TLSv1.2" and ">=TLSv1.2" do, "!TLSv1" and "<=TLSv1.3" do not.
func postfixNamed(value string) []string {
	names := []string{}
	for _, word := range postfixWords(value) {
		if lowest, bound := strings.CutPrefix(word, ">="); bound {
			names = append(names, postfixBound(lowest))
		} else if !strings.HasPrefix(word, "!") && !strings.HasPrefix(word, "<=") {
			names = append(names, word)
		}
	}
	return names
}

// postfixLeavesTLS13 says whether a protocols setting leaves TLS 1.3 on: not
// excluded, not above the maximum, and among the versions listed if it lists
// them.
func postfixLeavesTLS13(value string) bool {
	listed, includes := false, false
	for _, word := range postfixWords(strings.ToLower(value)) {
		highest, bound := strings.CutPrefix(word, "<=")
		switch {
		case word == "!tlsv1.3":
			return false
		case bound:
			// Any other number is a version still to come.
			if slices.Contains(belowTLS13, strings.ToLower(postfixBound(highest))) {
				return false
			}
		case strings.HasPrefix(word, "!"), strings.HasPrefix(word, ">="):
		default:
			listed = true
			includes = includes || word == "tlsv1.3"
		}
	}
	return !listed || includes
}
