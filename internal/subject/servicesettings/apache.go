package servicesettings

// Apache. Its defaults are the TLS library's.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var apache = service{
	names: []string{servicereport.Apache},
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
