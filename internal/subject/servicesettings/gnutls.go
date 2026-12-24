package servicesettings

import "strings"

// gnuTLSPriority reads a priority string, in which a program tells GnuTLS what
// to allow:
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
func gnuTLSPriority(value string) (mlKEM, tls13 bool) {
	words := strings.Split(strings.ToUpper(strings.TrimSpace(value)), ":")
	switch set := words[0]; {
	case set == "" || strings.HasPrefix(set, "@"):
		mlKEM, tls13 = true, true
	case set == "NONE" || strings.HasPrefix(set, "SUITEB"): // Suite B is TLS 1.2
	default:
		tls13 = true
	}
	for _, word := range words[1:] {
		if word == "" {
			continue
		}
		on := word[0] == '+'
		switch name := strings.TrimLeft(word, "+-!"); {
		case name == "VERS-ALL" || name == "VERS-TLS-ALL" || name == "VERS-TLS1.3":
			tls13 = on
		case !on && (name == "GROUP-ALL" || name == "CURVE-ALL"):
			mlKEM = false
		case on && strings.HasPrefix(name, "GROUP-") && strings.Contains(name, "MLKEM"):
			mlKEM = true
		}
	}
	return mlKEM, tls13
}
