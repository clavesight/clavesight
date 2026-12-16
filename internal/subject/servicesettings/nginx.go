package servicesettings

// nginx. Its defaults are the TLS library's.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var nginx = service{
	names: []string{serviceconf.Nginx.Name},
	read: webServer{layout: serviceconf.Nginx, settings: []string{"ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers"},
		command: "ssl_conf_command"}.read,
	restriction: func(s hostreport.ServiceSetting, _ []hostreport.ServiceSetting) (why, fix string) {
		switch s.Name {
		case "ssl_conf_command":
			return commandRestriction(s.Value)
		case "ssl_ecdh_curve":
			return groupList(s.Value)
		case "ssl_protocols":
			if strings.Contains(s.Value, "$") || slices.ContainsFunc(strings.Fields(s.Value), func(v string) bool { return strings.EqualFold(v, "TLSv1.3") }) {
				return "", ""
			}
			return noTLS13, "allow TLSv1.3, or remove the line"
		}
		return "", ""
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if s.Name == "ssl_protocols" {
			return strings.Fields(s.Value)
		}
		return nil
	},
}
