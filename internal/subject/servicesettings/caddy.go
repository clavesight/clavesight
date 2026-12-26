package servicesettings

// Caddy: the "tls" block of a site, or of a piece that sites import.
//
//	example.com {
//	    tls {
//	        protocols tls1.2 tls1.3
//	        curves x25519mlkem768 x25519
//	    }
//	}
//
// Tried with 2.11.9 (FreeBSD 15.1): it accepts ML-KEM with nothing set, and
// "curves" rules it out when it names none. "protocols" gives the lowest
// version and then the highest, so only a second word can switch TLS 1.3 off.
// "curves" given twice adds up; the last "protocols" counts. Caddy does not
// start with a name it does not know, and knows them in lower case only:
// x25519mlkem768 from 2.10 (its source), and not secp256r1mlkem768.
//
// "tls_curves" is the same for the connections to the servers behind Caddy (tried 2026-12-25).
//
// In Caddy's JSON the lists are "curves", for both, and "cipher_suites", and the versions are
// "protocol_min" and "protocol_max" (tried 2026-12-26). The name of such a setting starts with
// where it is: "srv0.tls_connection_policies.curves".

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var caddy = service{
	names: []string{servicereport.Caddy},
	ciphers: func(s servicereport.Setting) string {
		if word := caddyWord(s.Name); word == "ciphers" || word == "cipher_suites" {
			return s.Value
		}
		return ""
	},
	groups: func(s servicereport.Setting) string {
		if word := caddyWord(s.Name); word == "curves" || word == "tls_curves" {
			return s.Value
		}
		return ""
	},
	suitesNeedGroup: true,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if strings.Contains(s.Value, "{") {
			return "", "" // "{$CURVES}" or "{args[0]}", known only when Caddy runs
		}
		switch caddyWord(s.Name) {
		case "curves", "tls_curves":
			if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "remove the " + caddyPlace(s) + ", or add `x25519mlkem768` to it if Caddy is 2.10 or later (an older one does not start with that name)"
			}
		case "protocols":
			if words := strings.Fields(s.Value); len(words) > 1 && words[1] != "tls1.3" {
				return noTLS13, "make its second version `tls1.3`, or remove the line"
			}
		case "protocol_max":
			if s.Value != "tls1.3" {
				return noTLS13, "remove the setting"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if word := caddyWord(s.Name); word != "protocols" && word != "protocol_min" {
			return nil
		}
		// "tls1.2 tls1.2" is one version.
		return slices.Compact(strings.Fields(strings.ReplaceAll(s.Value, "tls", "TLSv")))
	},
}

// caddyWord is the last part of a setting's name, which says what it sets.
func caddyWord(name string) string { return name[strings.LastIndex(name, ".")+1:] }

// caddyPlace is what to remove: a line of a Caddyfile, or a setting in JSON, which can be all
// on one line.
func caddyPlace(s servicereport.Setting) string {
	if strings.Contains(s.Name, ".") {
		return "setting"
	}
	return "line"
}
