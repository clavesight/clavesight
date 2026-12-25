package servicesettings

// Postfix. Its key exchange groups are two lists, one for elliptic curves
// and one for finite-field groups, shared by the server that receives mail
// and the client that sends it. What it can be told depends on its version:
//
//   - 3.10 and later take any group OpenSSL has;
//   - earlier releases take elliptic curves only, so naming ML-KEM does
//     nothing;
//   - from 3.6.17, 3.7.13, 3.8.8 and 3.9.2 both lists can be set empty, which
//     leaves the choice to OpenSSL (tried 2026-12-25 with 3.8.22 and OpenSSL 3.5: ML-KEM
//     then works, and with the first alone empty no elliptic curve does);
//   - its own lists, for a setting that is not there, have ML-KEM in 3.11 and not
//     in 3.10 (tried with 3.10.6 on Ubuntu and 3.11.7 on FreeBSD).
//
// With ML-KEM alone in the first list, tried 2026-12-25 with 3.10.6 as the server and,
// for the groups it offers, as the client:
//
//   - TLS 1.3 still takes the classical groups of the second list, which has some unless it
//     is set to nothing (from 3.11 it is empty by itself);
//   - TLS 1.2 takes RSA and DHE, whatever both lists say. With TLS 1.3 alone nothing
//     classical is left, nor with those suites left out ("kRSA, kDHE"; "DHE" does not
//     reach the anonymous ones).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject/cipherlists"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var postfix = service{
	names:       []string{servicereport.Postfix},
	restriction: postfixRestriction,
	remark:      postfixRemark,
	versions: func(s servicereport.Setting) []string {
		// Its own versions are listed for postfixRemark alone, not to be judged.
		if !s.Default && postfixVersionsSetting(s.Name) {
			return postfixNamed(s.Value)
		}
		return nil
	},
}

// postfixVersionsSetting says whether a setting is one of TLS versions, in main.cf or in a
// table of destinations.
func postfixVersionsSetting(name string) bool {
	return strings.HasSuffix(name, "_protocols") || name == servicereport.PostfixPolicyProtocols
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
func postfixRestriction(s servicereport.Setting, all []servicereport.Setting) (why, fix string) {
	if strings.Contains(s.Value, "$") {
		return "", ""
	}
	if postfixVersionsSetting(s.Name) {
		if postfixLeavesTLS13(s.Value) {
			return "", ""
		}
		if s.Name == servicereport.PostfixPolicyProtocols {
			return noTLS13, "allow `TLSv1.3`, or remove `protocols` from the line" // which has more in it
		}
		return noTLS13, "allow `TLSv1.3`, or remove the line"
	}
	minor, patch, known := PostfixVersion(s.Version)
	const setEmpty = "set `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` to nothing"
	const setList = "`tls_eecdh_auto_curves` to `X25519MLKEM768 X25519 prime256v1` (this needs OpenSSL 3.5 or later)"
	const addToIt = "add `X25519MLKEM768` to it (this needs OpenSSL 3.5 or later)"
	if s.Name == servicereport.PostfixFFDHE {
		switch {
		case s.Value == "" || !known || !emptyListsWork(minor, patch) || !postfixFirstEmpty(all):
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

// PostfixOnlyMLKEM says whether a value of the first list leaves ML-KEM alone in it, in a
// version that can be given ML-KEM by name.
func PostfixOnlyMLKEM(value, version string) bool {
	minor, _, known := PostfixVersion(version)
	return known && minor >= 10 && opensslrules.OnlyMLKEM(value)
}

// postfixRemark is the remark (see service) for a first list with ML-KEM alone. Which
// settings one program of Postfix's has is not in the report, so all of them must agree
// that nothing classical is left.
func postfixRemark(s servicereport.Setting, all []servicereport.Setting) (text string, only bool) {
	if s.Name != servicereport.PostfixCurves || !PostfixOnlyMLKEM(s.Value, s.Version) {
		return "", false
	}
	classical, older, lists, versions, suites := "", false, 0, 0, []string{}
	for _, other := range all {
		if other.Service == servicereport.Postfix {
			suites = append(suites, other.CipherLists...)
		}
		switch {
		case other.Service != servicereport.Postfix:
		case strings.Contains(other.Value, "$"):
			return "", false
		case other.Name == servicereport.PostfixCurves:
			if !opensslrules.OnlyMLKEM(other.Value) {
				return "", false // which of the two counts is not worked out
			}
		case other.Name == servicereport.PostfixFFDHE:
			lists++
			if other.Value != "" && !opensslrules.OnlyMLKEM(other.Value) {
				classical = other.Value
			}
		case postfixVersionsSetting(other.Name):
			versions++
			older = older || !PostfixOnlyTLS13(other.Value)
		}
	}
	// Every program that takes TLS 1.2 has its list of suites in the report.
	if len(suites) > 0 && !slices.ContainsFunc(suites, func(list string) bool { return !cipherlists.NeedGroup(list) }) {
		older = false
	}
	switch {
	case lists == 0 || versions == 0:
		return "", false // saved before they were listed
	case classical != "":
		return "names ML-KEM alone, but `" + servicereport.PostfixFFDHE + "` still allows classical groups (`" + classical + "`)", false
	case older:
		return onlyInTLS13, false
	}
	return onlyPostQuantum, true
}

// postfixFirstEmpty says whether a program of Postfix's may have the first list empty: one
// is, or none is in the report. Otherwise the second list is there for postfixRemark.
func postfixFirstEmpty(all []servicereport.Setting) bool {
	listed := false
	for _, s := range all {
		if s.Service == servicereport.Postfix && s.Name == servicereport.PostfixCurves {
			if s.Value == "" {
				return true
			}
			listed = true
		}
	}
	return !listed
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

// postfixLeavesTLS13 says whether a protocols setting leaves TLS 1.3 on.
func postfixLeavesTLS13(value string) bool { return postfixAllows(value, "tlsv1.3") }

// PostfixOnlyTLS13 says whether it leaves nothing else on.
func PostfixOnlyTLS13(value string) bool {
	return postfixLeavesTLS13(value) && !slices.ContainsFunc(belowTLS13, func(older string) bool { return postfixAllows(value, older) })
}

// postfixAllows says whether a protocols setting leaves a version on (in small letters):
// not excluded, not outside the bounds, and among the versions listed if it lists them.
func postfixAllows(value, version string) bool {
	order := append(slices.Clone(belowTLS13), "tlsv1.3")
	place := slices.Index(order, version)
	listed, includes := false, false
	for _, word := range postfixWords(strings.ToLower(value)) {
		highest, atMost := strings.CutPrefix(word, "<=")
		lowest, atLeast := strings.CutPrefix(word, ">=")
		switch {
		case word == "!"+version:
			return false
		case atMost:
			// Any other number is a version still to come.
			if bound := slices.Index(order, strings.ToLower(postfixBound(highest))); bound >= 0 && place > bound {
				return false
			}
		case atLeast:
			if place < slices.Index(order, strings.ToLower(postfixBound(lowest))) {
				return false
			}
		case strings.HasPrefix(word, "!"):
		default:
			listed = true
			includes = includes || word == version
		}
	}
	return !listed || includes
}
