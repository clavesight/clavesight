package servicesettings

// lighttpd. What its TLS allows is given to OpenSSL in one setting, a list of
// commands and values:
//
//	ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "TLSv1.2", "Groups" => "P-256")
//
// Tried with 1.4.76 (AlmaLinux 10) and 1.4.85 (FreeBSD 15.1): both accept
// ML-KEM with no setting, and "Groups", "Curves" and "MaxProtocol" rule it out
// when they leave it out. The older "ssl.ec-curve" changes nothing in either.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var lighttpd = service{
	names: []string{servicereport.Lighttpd},
	groups: func(s servicereport.Setting) string {
		if s.Name == servicereport.LighttpdCommand {
			return commandGroups(s.Value)
		}
		return ""
	},
	ciphers: func(s servicereport.Setting) string {
		if s.Name == servicereport.LighttpdCommand {
			return commandCiphers(s.Value)
		}
		return listIn("ssl.cipher-list")(s)
	},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if s.Name != servicereport.LighttpdCommand {
			return "", ""
		}
		if command, value, _ := strings.Cut(s.Value, " "); strings.EqualFold(command, "Protocol") {
			if slices.Contains(opensslProtocols(value), "TLSv1.3") {
				return "", ""
			}
			return noTLS13, "allow `TLSv1.3`, or remove it"
		}
		return commandRestriction(s.Value)
	},
	versions: func(s servicereport.Setting) []string {
		command, value, _ := strings.Cut(s.Value, " ")
		switch {
		case s.Name != servicereport.LighttpdCommand:
		case strings.EqualFold(command, "MinProtocol"):
			return []string{value}
		case strings.EqualFold(command, "Protocol"):
			// Those named, not those left on by saying nothing about them.
			return versionsOn(strings.ReplaceAll(value, ",", " "), false)
		}
		return nil
	},
}

// opensslProtocols gives the versions left on by OpenSSL's "Protocol" command:
// all are on to begin with, and each word switches one on, or off with "-"
// ("-ALL, TLSv1.2, TLSv1.3").
func opensslProtocols(value string) []string {
	return versionsOn("all "+strings.ReplaceAll(value, ",", " "), false)
}
