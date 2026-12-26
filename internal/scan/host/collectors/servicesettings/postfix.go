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
	postfixHighText   = regexp.MustCompile("\x00(aNULL:-aNULL:HIGH:[^\x00M][^\x00]*)\x00")
	postfixMediumText = regexp.MustCompile("\x00(aNULL:-aNULL:HIGH:MEDIUM[^\x00]*)\x00")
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
	ciphers := postfixCipherDefaults(root)
	for _, config := range layout.Open(root) {
		general := effective{}
		general.add(config, nil)
		listen, set := general["inet_interfaces"]
		loopback := set && localOnly(strings.ReplaceAll(listen.Value, "loopback-only", "localhost"))

		master, programs := serviceconf.PostfixMaster(root, config.Main)
		if len(programs) == 0 { // not to be read: as though it were as installed
			programs = []serviceconf.PostfixProgram{{Command: "smtpd"}, {Command: "smtp"}, {Command: "lmtp"}}
		}
		of := []servicereport.Setting{}
		for _, program := range programs {
			values := maps.Clone(general)
			for _, option := range program.Options {
				// Commas are taken for spaces, as they are in main.cf.
				value := strings.Join(strings.FieldsFunc(option.Values[0], func(r rune) bool { return r == ',' || r == ' ' }), " ")
				values[option.Word] = servicereport.Setting{File: master, Line: option.Number, Name: option.Word, Value: value}
			}
			values.expand()
			command, policies := program.Command, []postfixPolicy{}
			switch command {
			case "tlsproxy":
				if !slices.ContainsFunc(programs, func(p serviceconf.PostfixProgram) bool { return p.Command == "postscreen" }) {
					continue // it does nothing
				}
				command = "smtpd"
				values.forTLSProxy()
			case "smtp", "lmtp":
				policies = postfixPolicies(root, values[command+"_tls_policy_maps"])
			}
			uses := postfixInForce(command, values, policies)
			own := postfixPolicySettings(command, policies, values, config.Main, version, ciphers)
			if len(uses) == 0 && len(own) == 0 {
				continue // it uses no TLS
			}
			names := []string{}
			for _, use := range uses {
				names = append(names, use.protocols)
			}
			// Mail that it sends leaves the machine.
			local := program.Command == "smtpd" && (loopback || program.LocalOnly)
			settings := append(postfixSettings(names, values, config.Main, version, curves, ffdhe),
				postfixCiphers(command, uses, values, config.Main, version, ciphers)...)
			settings = append(settings, own...)
			for _, s := range settings {
				s.Service, s.Programs, s.Version, s.LocalOnly = layout.Name, layout.Programs, version, local
				same := func(o servicereport.Setting) bool { return o.File == s.File && o.Line == s.Line && o.Name == s.Name }
				if i := slices.IndexFunc(of, same); i >= 0 {
					of[i].LocalOnly = of[i].LocalOnly && local
					for _, list := range s.CipherLists {
						if !slices.Contains(of[i].CipherLists, list) {
							of[i].CipherLists = append(of[i].CipherLists, list)
						}
					}
				} else {
					of = append(of, s)
				}
			}
		}
		found = append(found, of...)
	}
	return found
}

// forTLSProxy puts the settings of tlsproxy, which does TLS for postscreen, in the place
// of smtpd's. Each has smtpd's as its default; one set to nothing counts as set (tried with
// 3.11.7).
func (e effective) forTLSProxy() {
	delete(e, "smtpd_tls_wrappermode")
	for name, setting := range maps.Clone(e) {
		if ending, is := strings.CutPrefix(name, "tlsproxy_"); is && !strings.HasPrefix(ending, "client_") {
			e["smtpd_"+ending] = setting
		}
	}
}

// postfixUse is a way in which a program uses TLS.
type postfixUse struct {
	protocols string // the setting of TLS versions that counts ("smtp_tls_protocols")
	proof     bool   // the other side must prove itself, so no anonymous suite is of use
	ownSuites bool   // only policies with cipher suites of their own have it
}

// postfixInForce gives the ways in which a program with these settings uses TLS, none if
// it does not. Where TLS must be used, only the "mandatory" versions count (tried with
// 3.10.6). lmtp has the settings of smtp under its own name (tried with 3.8.5). A policy
// that names its own versions is not among them.
func postfixInForce(command string, values effective, policies []postfixPolicy) []postfixUse {
	if command != "smtpd" && command != "smtp" && command != "lmtp" {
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
	uses := postfixUses(command, level, values)
	for _, policy := range policies {
		if policy.protocols != nil {
			continue // postfixPolicySettings has them
		}
		for _, use := range postfixUses(command, policy.level, values) {
			use.ownSuites = policy.ownSuites()
			if i := slices.IndexFunc(uses, func(u postfixUse) bool { return u.protocols == use.protocols }); i >= 0 {
				uses[i].proof = uses[i].proof && use.proof
				uses[i].ownSuites = uses[i].ownSuites && use.ownSuites
			} else {
				uses = append(uses, use)
			}
		}
	}
	return uses
}

// postfixUses gives the ways in which a program uses TLS at one level.
func postfixUses(command, level string, values effective) []postfixUse {
	proof := command != "smtpd" && slices.Contains([]string{"dane-only", "fingerprint", "verify", "secure"}, level) ||
		command == "smtpd" && (servicesettings.IsOn(values["smtpd_tls_ask_ccert"].Value) || level == "encrypt" && servicesettings.IsOn(values["smtpd_tls_req_ccert"].Value))
	usual, mandatory := command+"_tls_protocols", command+"_tls_mandatory_protocols"
	switch level {
	case "none":
		return nil
	case "encrypt", "dane-only", "fingerprint", "verify", "secure":
		return []postfixUse{{protocols: mandatory, proof: proof}}
	case "dane": // TLS must be used with each server that publishes its key
		return []postfixUse{{protocols: usual, proof: proof}, {protocols: mandatory, proof: proof}}
	}
	return []postfixUse{{protocols: usual, proof: proof}}
}

// postfixPolicySettings gives the settings that policies have of their own, with the lists
// of cipher suites that they make with those of main.cf.
func postfixPolicySettings(command string, policies []postfixPolicy, values effective, main, version string, ciphers map[string]string) []servicereport.Setting {
	found := []servicereport.Setting{}
	for _, policy := range policies {
		if policy.protocols == nil && !policy.ownSuites() {
			continue
		}
		own := maps.Clone(values)
		for _, use := range postfixUses(command, policy.level, values) {
			form := strings.TrimSuffix(use.protocols, "protocols")
			if policy.protocols != nil {
				own[use.protocols] = *policy.protocols
				if !slices.ContainsFunc(found, func(s servicereport.Setting) bool {
					return s.File == policy.protocols.File && s.Line == policy.protocols.Line && s.Name == policy.protocols.Name
				}) {
					found = append(found, *policy.protocols)
				}
			}
			if policy.ciphers != nil {
				own[form+"ciphers"] = *policy.ciphers
			}
			if policy.exclude != nil {
				delete(own, command+"_tls_exclude_ciphers")
				delete(own, command+"_tls_mandatory_exclude_ciphers")
				own[form+"exclude_ciphers"] = *policy.exclude
			}
			settings := postfixCiphers(command, []postfixUse{use}, own, main, version, ciphers)
			if i := slices.IndexFunc(settings, func(s servicereport.Setting) bool {
				return s.Name == servicereport.PostfixPolicyCiphers || s.Name == servicereport.PostfixPolicyExclude
			}); i > 0 {
				// The list is this policy's, and not main.cf's.
				settings[i].CipherLists, settings[0].CipherLists = settings[0].CipherLists, nil
			}
			found = append(found, settings...)
		}
	}
	return found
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

// postfixCipherDefaults gives Postfix's own lists of cipher suites by the name of their
// setting, "" for one that cannot be read. They depend on the version (3.8 took the old
// suites out).
func postfixCipherDefaults(root string) map[string]string {
	high, _ := postfixText(root, "libpostfix-tls.so", postfixHighText)
	medium, _ := postfixText(root, "libpostfix-tls.so", postfixMediumText)
	return map[string]string{"tls_high_cipherlist": high, "tls_medium_cipherlist": medium}
}

// postfixCiphers gives the settings that make up one program's lists of cipher suites, if
// some are set: the grade ("high"), the list for that grade, and what to leave out of it.
// The first of them carries the list they make. uses names the settings of TLS versions
// that count for the program: the grade and the exclusions go by the same rule.
//
// If the list of groups has ML-KEM alone, the list of suites decides whether anything
// classical is left (servicesettings.postfixRemark), and is given in any case.
//
// Tried 2026-12-25 with 3.10.6, as the server and as the client.
func postfixCiphers(command string, uses []postfixUse, values effective, main, version string, defaults map[string]string) []servicereport.Setting {
	found := []servicereport.Setting{}
	onlyMLKEM := servicesettings.PostfixOnlyMLKEM(values[servicereport.PostfixCurves].Value, version)
	for _, use := range uses {
		protocols := use.protocols
		if use.ownSuites {
			continue
		}
		if s, set := values[protocols]; set && servicesettings.PostfixOnlyTLS13(s.Value) {
			continue // the lists are for older versions
		}
		form := strings.TrimSuffix(protocols, "protocols") // "smtpd_tls_", "smtpd_tls_mandatory_"
		pieces := []string{form + "exclude_ciphers"}
		if usual := command + "_tls_exclude_ciphers"; usual != pieces[0] {
			pieces = append(pieces, usual) // both count
		}
		excluded, broken := []string{}, false
		for _, piece := range pieces {
			for _, word := range strings.FieldsFunc(values[piece].Value, func(r rune) bool { return strings.ContainsRune(" \t,:", r) }) {
				broken = broken || strings.ContainsAny(word[:1], "!+-@") // it then takes no TLS connection
				excluded = append(excluded, word)
			}
		}
		// Where the other side must prove itself, an anonymous suite is no use, and Postfix
		// leaves them out (tried with "verify" and "smtpd_tls_ask_ccert").
		if use.proof {
			excluded = append(excluded, "aNULL")
		}

		grade, own := form+"ciphers", ""
		switch value := strings.ToLower(values[grade].Value); value {
		case "high", "medium":
			own = "tls_" + value + "_cipherlist"
		case "", "low", "export": // the last two are "medium" by now, and were weaker before 3.8
			if minor, _, known := servicesettings.PostfixVersion(version); value == "" || known && minor >= 8 {
				own = "tls_medium_cipherlist"
			}
		}
		pieces = append(pieces, grade)
		list := ""
		if own != "" {
			pieces = append(pieces, own)
			if list = values[own].Value; list == "" {
				list = defaults[own]
			}
		}
		lists := []string{}
		if !broken {
			for _, word := range excluded {
				if list != "" {
					list += ":!" + word
				}
			}
			// Postfix lowers OpenSSL's security level, which would shut out the anonymous
			// suites, unless the list sets one (tried with "may" and "encrypt").
			if list != "" && !use.proof && !strings.Contains(list, "@SECLEVEL") {
				list += ":@SECLEVEL=0"
			}
			lists = append(lists, list) // "" if it is not known
		}
		written := []servicereport.Setting{}
		for _, piece := range pieces {
			if s := values[piece]; s.Value != "" {
				written = append(written, s)
			}
		}
		if len(written) == 0 && onlyMLKEM {
			written = append(written, servicereport.Setting{File: main, Name: grade, Value: "medium", Default: true})
		}
		if len(written) > 0 {
			written[0].CipherLists = lists
		}
		found = append(found, written...)
	}
	return found
}
