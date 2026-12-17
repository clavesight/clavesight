package servicesettings

// Apache. Its defaults are the TLS library's.

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var apache = service{
	names: []string{serviceconf.Apache.Name},
	read: webServer{layout: serviceconf.Apache, settings: []string{"sslprotocol", "sslciphersuite"},
		command: "sslopensslconfcmd"}.read,
	restriction: func(s hostreport.ServiceSetting, _ []hostreport.ServiceSetting) (why, fix string) {
		switch s.Name {
		case "sslopensslconfcmd":
			return commandRestriction(s.Value)
		case "sslprotocol":
			return versionList(s.Value, apacheVersions)
		}
		return "", ""
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if s.Name == "sslprotocol" {
			return apacheVersions(s.Value)
		}
		return nil
	},
}
