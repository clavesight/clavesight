package servicesettings

// Postfix. Its key exchange groups are two lists, one for elliptic curves
// and one for finite-field groups, shared by the server that receives mail
// and the client that sends it. What it can be told depends on its version:
//
//   - 3.10 and later take any group OpenSSL has, and their own default
//     includes ML-KEM;
//   - earlier releases take elliptic curves only, so naming ML-KEM does
//     nothing;
//   - from 3.6.17, 3.7.13, 3.8.8 and 3.9.2 both lists can be set empty, which
//     leaves the choice to OpenSSL.
//
// Settings given for one port in master.cf ("-o name=value") are not read.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var postfix = service{
	names:       []string{serviceconf.Postfix.Name},
	read:        readPostfix,
	restriction: postfixRestriction,
	// Before 3.10 only releases that can be given empty lists have a way.
	needsUpgrade: func(s hostreport.ServiceSetting) bool {
		minor, patch, known := versionNumbers(s.Version)
		return s.Name == postfixCurves && known && minor < 10 && !emptyListsWork(minor, patch)
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if strings.HasSuffix(s.Name, "_protocols") {
			return postfixNamed(s.Value)
		}
		return nil
	},
}

const (
	postfixCurves = "tls_eecdh_auto_curves"
	postfixFFDHE  = "tls_ffdhe_auto_groups"
	// postfixOldCurves is the default list before 3.10.
	postfixOldCurves = "X25519 X448 prime256v1 secp521r1 secp384r1"
	// maxLibrary is the largest library searched for a version.
	maxLibrary = 8 << 20
)

// postfixLibraries are where the library that holds the version is.
var postfixLibraries = []string{"/usr/lib64/postfix/libpostfix-global.so",
	"/usr/lib/postfix/libpostfix-global.so", "/usr/local/lib/postfix/libpostfix-global.so"}

// postfixVersionText is a release ("3.8.5") or a snapshot ("3.11-20250101")
// as the library stores it, a string of its own.
var postfixVersionText = regexp.MustCompile("\x00(3\\.[0-9]{1,2}(\\.[0-9]{1,2}|-[0-9]{8}))\x00")

// postfixVersion is the installed version, "" if it cannot be read.
func postfixVersion(root string) string {
	for _, path := range postfixLibraries {
		data, err := rootfs.ReadFile(root, path, maxLibrary)
		if err != nil {
			continue
		}
		if found := postfixVersionText.FindSubmatch(data); found != nil {
			return string(found[1])
		}
	}
	return ""
}

// versionNumbers gives the minor and patch numbers of a 3.x version. A
// snapshot has patch 0.
func versionNumbers(version string) (minor, patch int, known bool) {
	rest, found := strings.CutPrefix(version, "3.")
	if !found {
		return 0, 0, false
	}
	rest, _, _ = strings.Cut(rest, "-")
	first, second, _ := strings.Cut(rest, ".")
	minor, err := strconv.Atoi(first)
	if err != nil {
		return 0, 0, false
	}
	patch, _ = strconv.Atoi(second)
	return minor, patch, true
}

// emptyListsWork says whether setting both lists empty leaves the choice to
// OpenSSL in this version.
func emptyListsWork(minor, patch int) bool {
	first := map[int]int{6: 17, 7: 13, 8: 8, 9: 2}
	needed, listed := first[minor]
	return minor >= 10 || listed && patch >= needed
}

// postfixLevels are the security levels at which TLS must be used, so that
// the "mandatory" settings apply.
var postfixLevels = []string{"encrypt", "dane-only", "fingerprint", "verify", "secure"}

// readPostfix gives the TLS settings of a Postfix that uses TLS, to receive
// mail or to send it.
func readPostfix(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	layout := serviceconf.Postfix
	if !installed(root, layout.Programs) {
		return found
	}
	version := postfixVersion(root)
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, nil)
		level := func(name, oldSwitch string) string {
			if l := strings.ToLower(values[name].Value); l != "" {
				return l
			}
			if isOn(values[oldSwitch].Value) {
				return "may"
			}
			return "none"
		}
		server := level("smtpd_tls_security_level", "smtpd_use_tls")
		if isOn(values["smtpd_enforce_tls"].Value) {
			server = "encrypt"
		}
		client := level("smtp_tls_security_level", "smtp_use_tls")
		if server == "none" && client == "none" {
			continue // no TLS, the default
		}
		listen, set := values["inet_interfaces"]
		reachable := server != "none" && !(set && localOnly(strings.ReplaceAll(listen.Value, "loopback-only", "localhost")))
		// Mail it sends leaves the machine, whatever it listens on.
		local := !reachable && client == "none"

		add := func(s hostreport.ServiceSetting) {
			s.Service, s.Programs, s.Version, s.LocalOnly = layout.Name, layout.Programs, version, local
			found = append(found, s)
		}
		minor, _, known := versionNumbers(version)
		switch s, set := values[postfixCurves]; {
		case set:
			add(s)
		case known && minor < 10:
			add(hostreport.ServiceSetting{File: config.Main, Name: postfixCurves, Value: postfixOldCurves, Default: true})
		}
		names := []string{postfixFFDHE}
		if server != "none" {
			names = append(names, "smtpd_tls_protocols")
			if slices.Contains(postfixLevels, server) {
				names = append(names, "smtpd_tls_mandatory_protocols")
			}
		}
		if client != "none" {
			names = append(names, "smtp_tls_protocols")
			if slices.Contains(postfixLevels, client) {
				names = append(names, "smtp_tls_mandatory_protocols")
			}
		}
		for _, name := range names {
			if s, set := values[name]; set {
				add(s)
			}
		}
	}
	return found
}

// postfixRestriction is restriction for Postfix's settings, which needs the
// other settings too.
func postfixRestriction(s hostreport.ServiceSetting, all []hostreport.ServiceSetting) (why, fix string) {
	if strings.Contains(s.Value, "$") {
		return "", ""
	}
	if strings.HasSuffix(s.Name, "_protocols") {
		if postfixLeavesTLS13(s.Value) {
			return "", ""
		}
		return noTLS13, "allow TLSv1.3, or remove the line"
	}
	if s.Name != postfixCurves {
		return "", ""
	}
	minor, patch, known := versionNumbers(s.Version)
	ffdhe, ffdheSet := "", false
	for _, other := range all {
		if other.Service == s.Service && other.File == s.File && other.Name == postfixFFDHE {
			ffdhe, ffdheSet = other.Value, true
		}
	}
	// Unset, the second list is empty from 3.10 and does not exist before
	// 3.8.
	bothEmpty := s.Value == "" && (ffdheSet && ffdhe == "" || !ffdheSet && known && (minor >= 10 || minor < 8))
	const setEmpty = "set tls_eecdh_auto_curves and tls_ffdhe_auto_groups to nothing"
	switch {
	case !known:
		if s.Value != "" && !allowsMLKEM(s.Value) {
			return noMLKEM, "remove the line, or add X25519MLKEM768 to it (this needs Postfix 3.10 and OpenSSL 3.5, or later)"
		}
	case bothEmpty && emptyListsWork(minor, patch):
	case minor >= 10:
		if !allowsMLKEM(s.Value) {
			return noMLKEM, "remove the line, or add X25519MLKEM768 to it (this needs OpenSSL 3.5 or later)"
		}
	case emptyListsWork(minor, patch):
		return "allows no ML-KEM group, and Postfix before 3.10 cannot be given one by name", setEmpty
	default:
		return "allows no ML-KEM group, and this Postfix cannot be given one",
			"upgrade to Postfix 3.10 or later, or to 3.8.8 or later and " + setEmpty + " (ML-KEM also needs OpenSSL 3.5 or later)"
	}
	return "", ""
}

// postfixNamed lists the versions a protocols setting names as allowed:
// "TLSv1.2" and ">=TLSv1.2" do, "!TLSv1" and "<=TLSv1.3" do not.
func postfixNamed(value string) []string {
	names := []string{}
	for _, word := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ':' || r == ',' }) {
		if word = strings.TrimPrefix(word, ">="); !strings.HasPrefix(word, "!") && !strings.HasPrefix(word, "<=") {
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
	for _, word := range strings.FieldsFunc(strings.ToLower(value), func(r rune) bool { return r == ' ' || r == ':' || r == ',' }) {
		switch {
		case word == "!tlsv1.3":
			return false
		case strings.HasPrefix(word, "<="):
			if word != "<=tlsv1.3" {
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
