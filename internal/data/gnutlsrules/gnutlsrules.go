// Package gnutlsrules says what GnuTLS's settings allow: a priority string, and a
// settings file (/etc/gnutls/config, or one named by GNUTLS_SYSTEM_PRIORITY_FILE).
//
// It works on the text of the settings alone, so that a saved result can be judged
// without the code that read it.
package gnutlsrules

import (
	"slices"
	"strings"
)

// allowed is what a priority string leaves on, as far as post-quantum key exchange goes.
type allowed struct {
	groups map[string]bool // those with ML-KEM, by name without "GROUP-"
	tls13  bool
}

// bySystem stands for the groups of a list that is judged elsewhere (Priority).
const bySystem = "@"

// Priority reads a priority string, in which a program tells GnuTLS what to allow:
//
//	NORMAL:-VERS-TLS1.3:+GROUP-X25519-MLKEM768
//
// The first word is a named set, and each one after it adds ("+") or removes
// ("-", "!"). None of GnuTLS's own sets has ML-KEM, and neither has "+GROUP-ALL":
// only its name brings it in. "@SYSTEM" is the set of the machine's crypto
// policy, and an empty string is GnuTLS's own default, which follows that too.
// What those allow is judged elsewhere, so both count as having it here.
//
// Every rule was tried with gnutls-cli --list of 3.8.10 (AlmaLinux 10,
// 2026-12-24). A name that GnuTLS does not know makes the whole string an error.
func Priority(value string) (mlKEM, tls13 bool) {
	words := split(value)
	start := allowed{groups: map[string]bool{bySystem: true}, tls13: true}
	if set := words[0]; set != "" && !strings.HasPrefix(set, "@") {
		start = named(set)
	}
	start.apply(words[1:])
	return len(start.groups) > 0, start.tls13
}

// OnlyMLKEM says whether a priority string leaves no key exchange groups on but those with
// ML-KEM, and then whether nothing else classical is left either: TLS 1.2 and older can
// take RSA, which has no groups, and DHE, if the program gives it numbers of its own.
//
// Tried 2026-12-25 by connecting to gnutls-serv 3.8.14: with
// "NORMAL:-GROUP-ALL:+GROUP-X25519-MLKEM768" TLS 1.2 still took RSA, and nothing classical
// with TLS 1.3 alone or with "-RSA". "GROUP-ALL" and "CURVE-ALL" are the same.
func OnlyMLKEM(value string) (groups, everything bool) {
	words := split(value)
	s, known := selected(value)
	if mlKEM, tls13 := Priority(value); !known || !mlKEM || !tls13 {
		return false, false
	}
	classical := words[0] != "NONE"
	for _, word := range words[1:] {
		if word == "-GROUP-ALL" || word == "!GROUP-ALL" || word == "-CURVE-ALL" || word == "!CURVE-ALL" {
			classical = false
			continue
		}
		name, on := strings.CutPrefix(word, "+")
		_, isSet := startingAt(name) // which brings its groups with it
		isGroup := strings.HasPrefix(name, "GROUP-") || strings.HasPrefix(name, "CURVE-")
		classical = classical || on && (isSet || isGroup && !strings.Contains(name, "MLKEM"))
	}
	if classical {
		return false, false
	}
	older := slices.ContainsFunc(oldVersions, func(version string) bool { return s.versions[version] })
	for exchange := range s.exchanges {
		if older && !strings.HasPrefix(exchange, "ECDHE-") {
			return true, false
		}
	}
	return true, true
}

// split gives the words of a priority string, in capitals; there is always one.
func split(value string) []string {
	return strings.Split(strings.ToUpper(strings.TrimSpace(value)), ":")
}

// named is what one of GnuTLS's own sets allows.
func named(set string) allowed {
	return allowed{groups: map[string]bool{}, tls13: set != "NONE" && !strings.HasPrefix(set, "SUITEB")} // Suite B is TLS 1.2
}

// apply adds and removes what the words after the set say.
func (a *allowed) apply(words []string) {
	for _, word := range words {
		if word == "" {
			continue
		}
		on := word[0] == '+'
		name := strings.TrimLeft(word, "+-!")
		group, isGroup := strings.CutPrefix(name, "GROUP-")
		switch {
		case name == "VERS-ALL" || name == "VERS-TLS-ALL" || name == "VERS-TLS1.3":
			a.tls13 = on
		case !on && (name == "GROUP-ALL" || name == "CURVE-ALL"):
			a.groups = map[string]bool{}
		case !isGroup || !strings.Contains(group, "MLKEM"):
		case on:
			a.groups[group] = true
		default:
			delete(a.groups, group)
		}
	}
}

// Answer is what a settings file means for programs that make no choice of their own.
type Answer struct {
	Offers bool   // a post-quantum key exchange is offered
	Why    string // why not: "asks for no ML-KEM group"
	// Everyone says that this holds for programs that make their own choice too.
	Everyone bool
}

// Reason is Why, for a report: it says so if programs that choose for themselves are not
// held by the file.
func (a Answer) Reason() string {
	if a.Everyone {
		return a.Why
	}
	return a.Why + ", for programs that do not set their own"
}

// File judges the settings of a file (gnutlsreport.Config, which explains the text and
// systemDefault). Tried 2026-12-25 with GnuTLS 3.8.14 of Fedora 45 and of Arch, by
// connecting to gnutls-serv:
//
//   - a program that asks for nothing gets "default-priority-string", the last one in the
//     file, or else the build's own: "@SYSTEM" for Red Hat's and Fedora's, "NORMAL" for
//     others;
//   - "@SYSTEM" is the file's list of that name. In a file whose "override-mode" is
//     "allowlist" it is instead what the file enables, and every build's default;
//   - "disabled-version" and "tls-disabled-group" hold even for programs that make their
//     own choice, and an allow list does not;
//   - a build that uses "@SYSTEM" makes no TLS connections if the file does not have it.
func File(settings []string, systemDefault bool) Answer {
	sets, off := map[string]string{}, map[string]bool{}
	list := allowed{groups: map[string]bool{}}
	byList, tls13Off, choice := false, false, ""
	for _, setting := range settings {
		name, value, _ := strings.Cut(setting, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		upper := strings.ToUpper(value)
		switch strings.ToLower(name) {
		case "override-mode":
			byList = upper == "ALLOWLIST"
		case "default-priority-string":
			choice = value
		case "disabled-version":
			tls13Off = tls13Off || upper == "TLS1.3"
		case "enabled-version":
			list.tls13 = list.tls13 || upper == "TLS1.3"
		case "tls-disabled-group":
			off[strings.TrimPrefix(upper, "GROUP-")] = true
		case "tls-enabled-group":
			list.apply([]string{"+GROUP-" + strings.TrimPrefix(upper, "GROUP-")})
		default:
			if strings.HasPrefix(name, "@") {
				sets[strings.ToUpper(name)] = value
			}
		}
	}
	if tls13Off {
		return Answer{Why: "switches TLS 1.3 off, which post-quantum key exchange needs", Everyone: true}
	}
	if choice == "" {
		choice = "NORMAL"
		if systemDefault || byList {
			choice = "@SYSTEM"
		}
	}
	words := split(choice)
	result := named(words[0])
	if strings.HasPrefix(words[0], "@") {
		found := false
		// "@A,B" is the first of these that there is.
		for _, set := range strings.Split(strings.TrimPrefix(words[0], "@"), ",") {
			value, known := sets["@"+set]
			switch {
			case set == "SYSTEM" && byList:
				result, found = list, true
			case known:
				inner := split(value)
				result, found = named(inner[0]), true
				result.apply(inner[1:])
			case set == "NORMAL" || set == "NONE" || strings.HasPrefix(set, "SECURE") || strings.HasPrefix(set, "PERFORMANCE"):
				result, found = named(set), true
			}
			if found {
				break
			}
		}
		if !found {
			return Answer{Why: "has no list `" + words[0] + "`, without which GnuTLS makes no TLS connections"}
		}
	}
	result.apply(words[1:])
	asked := []string{}
	for group := range result.groups {
		if off[group] {
			asked = append(asked, group)
			delete(result.groups, group)
		}
	}
	slices.Sort(asked)
	switch {
	case !result.tls13:
		return Answer{Why: "does not allow TLS 1.3, which post-quantum key exchange needs"}
	case len(result.groups) == 0 && len(asked) > 0:
		return Answer{Why: "disables the ML-KEM group it asks for (" + strings.Join(asked, ", ") + ")"}
	case len(result.groups) == 0:
		return Answer{Why: "asks for no ML-KEM group"}
	}
	return Answer{Offers: true}
}
