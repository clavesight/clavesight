package servicesettings

// Postfix. main.cf has the settings, and master.cf can change them for one port
// (serviceconf.PostfixMaster). A setting of main.cf that no program of Postfix's
// uses, because each has its own, is not reported.
//
// What its two lists of groups are when they are not set depends on the version, and is
// read from its library.

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

const (
	// The default lists of the versions before 3.11, for when they cannot be read.
	postfixOldCurves = "X25519 X448 prime256v1 secp521r1 secp384r1"
	postfixOldFFDHE  = "ffdhe2048 ffdhe3072"
	// The TLS versions of each program that is not told others ("postconf -d" of 3.10.6
	// and 3.11.7).
	postfixVersions = ">=TLSv1"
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
	minor, _, known := servicesettings.PostfixVersion(version)
	if known && minor <= 10 {
		curves = postfixOldCurves
		if minor >= 8 {
			ffdhe = postfixOldFFDHE
		}
	}
	return curves, ffdhe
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
			for _, s := range postfixSettings(names, values, config.Main, version, curves, ffdhe) {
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
	case command == "smtpd" && servicesettings.IsOn(values["smtpd_tls_wrappermode"].Value):
		level = "encrypt" // TLS from the start, whatever the level
	case level != "":
	case servicesettings.IsOn(values[command+"_enforce_tls"].Value):
		level = "encrypt"
	case servicesettings.IsOn(values[command+"_use_tls"].Value):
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
func postfixSettings(names []string, values effective, main, version, curves, ffdhe string) []servicereport.Setting {
	found := []servicereport.Setting{}
	list, set := values[servicereport.PostfixCurves]
	switch {
	case set:
		found = append(found, list)
	case curves != "" && !opensslrules.AllowsMLKEM(curves):
		found = append(found, servicereport.Setting{File: main, Name: servicereport.PostfixCurves, Value: curves, Default: true})
	}
	// The second list has no post-quantum groups of its own. It matters if the first is
	// empty: only when both are does OpenSSL choose. And if the first has ML-KEM alone:
	// whether anything classical is left then depends on it, and on the versions.
	onlyMLKEM := set && servicesettings.PostfixOnlyMLKEM(list.Value, version)
	if set && (list.Value == "" || onlyMLKEM) {
		if second, set := values[servicereport.PostfixFFDHE]; set {
			found = append(found, second)
		} else if ffdhe != "" || onlyMLKEM {
			found = append(found, servicereport.Setting{File: main, Name: servicereport.PostfixFFDHE, Value: ffdhe, Default: true})
		}
	}
	for _, name := range names {
		if s, set := values[name]; set {
			found = append(found, s)
		} else if onlyMLKEM {
			found = append(found, servicereport.Setting{File: main, Name: name, Value: postfixVersions, Default: true})
		}
	}
	return found
}
