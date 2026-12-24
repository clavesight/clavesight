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
//     in 3.10 (tried with 3.10.6 on Ubuntu and 3.11.7 on FreeBSD). They are read
//     from its library.
//
// main.cf has the settings, and master.cf can change them for one port
// (serviceconf.PostfixMaster). A setting of main.cf that no program of Postfix's
// uses, because each has its own, is not reported.

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var postfix = service{
	names:       []string{servicereport.Postfix},
	read:        readPostfix,
	restriction: postfixRestriction,
	versions: func(s servicereport.Setting) []string {
		if strings.HasSuffix(s.Name, "_protocols") {
			return postfixNamed(s.Value)
		}
		return nil
	},
}

const (
	// The default lists of the versions before 3.11, for when they cannot be read.
	postfixOldCurves = "X25519 X448 prime256v1 secp521r1 secp384r1"
	postfixOldFFDHE  = "ffdhe2048 ffdhe3072"
	// maxLibrary is the largest library searched for a version.
	maxLibrary = 8 << 20
)

// postfixLibraries are the folders of Postfix's own libraries.
var postfixLibraries = []string{"/usr/lib64/postfix", "/usr/lib/postfix", "/usr/local/lib/postfix"}

// What is looked for in them, each a string of its own.
var (
	// A release ("3.8.5") or a snapshot ("3.11-20250101").
	postfixVersionText = regexp.MustCompile("\x00(3\\.[0-9]{1,2}(\\.[0-9]{1,2}|-[0-9]{8}))\x00")
	// "X25519 X448 prime256v1 ", or "?X25519MLKEM768:DEFAULT".
	postfixCurvesText = regexp.MustCompile("\x00([?*]?X25519[A-Za-z0-9_]*[ :][A-Za-z0-9_ :?*/-]*)\x00")
	postfixFFDHEText  = regexp.MustCompile("\x00(ffdhe2048[a-z0-9 :]*)\x00")
)

// postfixText finds a text in one of Postfix's libraries. read says whether there is
// such a library.
func postfixText(root, library string, text *regexp.Regexp) (found string, read bool) {
	for _, folder := range postfixLibraries {
		data, err := rootfs.ReadFile(root, folder+"/"+library, maxLibrary)
		if err != nil {
			continue
		}
		read = true
		if match := text.FindSubmatch(data); match != nil {
			return strings.TrimSpace(string(match[1])), true
		}
	}
	return "", read
}

// postfixVersion is the installed version, "" if it cannot be read.
func postfixVersion(root string) string {
	version, _ := postfixText(root, "libpostfix-global.so", postfixVersionText)
	return version
}

// postfixDefaults gives Postfix's own two lists, "" for one that is empty, that this
// version does not have, or that is not known.
func postfixDefaults(root, version string) (curves, ffdhe string) {
	const library = "libpostfix-tls.so"
	if curves, _ = postfixText(root, library, postfixCurvesText); curves != "" {
		ffdhe, _ = postfixText(root, library, postfixFFDHEText)
		return curves, ffdhe
	}
	minor, _, known := PostfixVersion(version)
	if known && minor <= 10 {
		curves = postfixOldCurves
		if minor >= 8 {
			ffdhe = postfixOldFFDHE
		}
	}
	return curves, ffdhe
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

// readPostfix gives the TLS settings of a Postfix that uses TLS, to receive
// mail or to send it.
func readPostfix(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Postfix
	if !installed(root, layout.Programs) {
		return found
	}
	version := postfixVersion(root)
	curves, ffdhe := postfixDefaults(root, version)
	for _, config := range layout.Open(root) {
		general := effective{}
		general.add(config, nil)
		listen, set := general["inet_interfaces"]
		loopback := set && localOnly(strings.ReplaceAll(listen.Value, "loopback-only", "localhost"))

		master, programs := serviceconf.PostfixMaster(root, config.Main)
		if len(programs) == 0 { // not to be read: as though it were as installed
			programs = []serviceconf.PostfixProgram{{Command: "smtpd"}, {Command: "smtp"}}
		}
		of := []servicereport.Setting{}
		for _, program := range programs {
			values := maps.Clone(general)
			for _, option := range program.Options {
				// Commas are taken for spaces, as they are in main.cf.
				value := strings.Join(strings.FieldsFunc(option.Values[0], func(r rune) bool { return r == ',' || r == ' ' }), " ")
				values[option.Word] = servicereport.Setting{File: master, Line: option.Number, Name: option.Word, Value: value}
			}
			names := postfixInForce(program.Command, values)
			if len(names) == 0 {
				continue // it uses no TLS
			}
			// Mail that it sends leaves the machine.
			local := program.Command == "smtpd" && (loopback || program.LocalOnly)
			for _, s := range postfixSettings(names, values, config.Main, curves, ffdhe) {
				s.Service, s.Programs, s.Version, s.LocalOnly = layout.Name, layout.Programs, version, local
				same := func(o servicereport.Setting) bool { return o.File == s.File && o.Line == s.Line && o.Name == s.Name }
				if i := slices.IndexFunc(of, same); i >= 0 {
					of[i].LocalOnly = of[i].LocalOnly && local
				} else {
					of = append(of, s)
				}
			}
		}
		found = append(found, of...)
	}
	return found
}

// postfixInForce names the settings of TLS versions that count for a program with
// these settings, none if it uses no TLS. Where TLS must be used, only the
// "mandatory" ones do (tried with 3.10.6).
func postfixInForce(command string, values effective) []string {
	if command != "smtpd" && command != "smtp" {
		return nil
	}
	// The old switches count only while the level is not set, even if it
	// is set to "none" (tried with 3.8.5).
	level := strings.ToLower(values[command+"_tls_security_level"].Value)
	switch {
	case command == "smtpd" && IsOn(values["smtpd_tls_wrappermode"].Value):
		level = "encrypt" // TLS from the start, whatever the level
	case level != "":
	case IsOn(values[command+"_enforce_tls"].Value):
		level = "encrypt"
	case IsOn(values[command+"_use_tls"].Value):
		level = "may"
	default:
		level = "none"
	}
	usual, mandatory := command+"_tls_protocols", command+"_tls_mandatory_protocols"
	switch level {
	case "none":
		return nil
	case "encrypt", "dane-only", "fingerprint", "verify", "secure":
		return []string{mandatory}
	case "dane": // TLS must be used with each server that publishes its key
		return []string{usual, mandatory}
	}
	return []string{usual}
}

// postfixSettings gives the settings of one program: the lists of groups, and those
// of the names that are set. curves and ffdhe are Postfix's own lists, for a list
// that is not set; they are given only if they decide something.
func postfixSettings(names []string, values effective, main, curves, ffdhe string) []servicereport.Setting {
	found := []servicereport.Setting{}
	list, set := values[servicereport.PostfixCurves]
	switch {
	case set:
		found = append(found, list)
	case curves != "" && !opensslrules.AllowsMLKEM(curves):
		found = append(found, servicereport.Setting{File: main, Name: servicereport.PostfixCurves, Value: curves, Default: true})
	}
	// The second list has no post-quantum groups. It matters if the first is empty:
	// only when both are does OpenSSL choose.
	if set && list.Value == "" {
		if second, set := values[servicereport.PostfixFFDHE]; set {
			found = append(found, second)
		} else if ffdhe != "" {
			found = append(found, servicereport.Setting{File: main, Name: servicereport.PostfixFFDHE, Value: ffdhe, Default: true})
		}
	}
	for _, name := range names {
		if s, set := values[name]; set {
			found = append(found, s)
		}
	}
	return found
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
