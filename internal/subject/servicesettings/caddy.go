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

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var caddy = service{
	names:           []string{servicereport.Caddy},
	ciphers:         listIn("ciphers"),
	groups:          groupsIn("curves", "tls_curves"),
	suitesNeedGroup: true,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if strings.Contains(s.Value, "{") {
			return "", "" // "{$CURVES}" or "{args[0]}", known only when Caddy runs
		}
		switch s.Name {
		case "curves", "tls_curves":
			if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "remove the line, or add `x25519mlkem768` to it if Caddy is 2.10 or later (an older one does not start with that name)"
			}
		case "protocols":
			if words := strings.Fields(s.Value); len(words) > 1 && words[1] != "tls1.3" {
				return noTLS13, "make its second version `tls1.3`, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name != "protocols" {
			return nil
		}
		// "tls1.2 tls1.2" is one version.
		return slices.Compact(strings.Fields(strings.ReplaceAll(s.Value, "tls", "TLSv")))
	},
}
