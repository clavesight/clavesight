package servicesettings

// nginx. Its defaults are the TLS library's, but for one: before 1.23.4,
// with no ssl_protocols line, it does not offer TLS 1.3. The Red Hat family's
// packages change that (tried: 1.20.1 on a RHEL 9 rebuild offers it; Debian
// 12's and Ubuntu 22.04's builds do not, though their own nginx.conf sets the
// line).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var nginx = service{
	names: []string{servicereport.Nginx},
	ciphers: func(s servicereport.Setting) string {
		if s.Name == "ssl_conf_command" {
			return commandCiphers(s.Value)
		}
		return listIn("ssl_ciphers")(s)
	},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case "ssl_conf_command":
			return commandRestriction(s.Value)
		case "ssl_ecdh_curve":
			return groupList(s.Value)
		case "ssl_protocols":
			if strings.Contains(s.Value, "$") || slices.ContainsFunc(strings.Fields(s.Value), func(v string) bool { return strings.EqualFold(v, "TLSv1.3") }) {
				return "", ""
			}
			if s.Default {
				return "leaves TLS 1.3 out, which post-quantum key exchange needs, as nginx does before 1.23.4",
					"add the line `ssl_protocols TLSv1.2 TLSv1.3;`"
			}
			return noTLS13, "allow `TLSv1.3`, or remove the line"
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "ssl_protocols" {
			return strings.Fields(s.Value)
		}
		return nil
	},
}
