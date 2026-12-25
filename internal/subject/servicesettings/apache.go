package servicesettings

// Apache. Its defaults are the TLS library's.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var apache = service{
	names: []string{servicereport.Apache},
	groups: func(s servicereport.Setting) string {
		if s.Name == "sslopensslconfcmd" {
			return commandGroups(s.Value)
		}
		return ""
	},
	ciphers: func(s servicereport.Setting) string {
		switch s.Name {
		case "sslopensslconfcmd":
			return commandCiphers(s.Value)
		case "sslciphersuite":
			// The name of a protocol can come first: "TLSv1.3" has a list of its own.
			if protocol, list, two := strings.Cut(s.Value, " "); two && strings.EqualFold(protocol, "TLSv1.3") {
				return ""
			} else if two && strings.EqualFold(protocol, "SSL") {
				return list
			}
			return s.Value
		}
		return ""
	},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case "sslopensslconfcmd":
			return commandRestriction(s.Value)
		case "sslprotocol":
			return versionList(s.Value, apacheVersions)
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "sslprotocol" {
			return apacheVersions(s.Value)
		}
		return nil
	},
}
