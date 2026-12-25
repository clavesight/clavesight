package servicesettings

// nginx. Its defaults are the TLS library's, but for one: before 1.23.4,
// with no ssl_protocols line, it does not offer TLS 1.3. The Red Hat family's
// packages change that (tried: 1.20.1 on a RHEL 9 rebuild offers it; Debian
// 12's and Ubuntu 22.04's builds do not, though their own nginx.conf sets the
// line).
//
// The settings for the servers behind it have the same names after "proxy_", "grpc_" or
// "uwsgi_", and there is none for groups but the command. Before 1.23.4, TLS 1.3 is not
// offered to those servers in Red Hat's packages either (tried 2026-12-25).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var nginx = service{
	names: []string{servicereport.Nginx},
	groups: func(s servicereport.Setting) string {
		switch nginxWord(s.Name) {
		case "ssl_conf_command":
			return commandGroups(s.Value)
		case "ssl_ecdh_curve":
			return s.Value
		}
		return ""
	},
	onward: func(name string) string { return strings.TrimSuffix(name, nginxWord(name)) },
	ciphers: func(s servicereport.Setting) string {
		if nginxWord(s.Name) == "ssl_conf_command" {
			return commandCiphers(s.Value)
		}
		if nginxWord(s.Name) == "ssl_ciphers" {
			return s.Value
		}
		return ""
	},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch nginxWord(s.Name) {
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
					"add the line `" + s.Name + " TLSv1.2 TLSv1.3;`"
			}
			return noTLS13, "allow `TLSv1.3`, or remove the line if nginx is 1.23.4 or later"
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if nginxWord(s.Name) == "ssl_protocols" {
			return strings.Fields(s.Value)
		}
		return nil
	},
}

// nginxWord is a setting's name without the start that says it is for the servers behind
// nginx: "ssl_protocols" for "proxy_ssl_protocols".
func nginxWord(name string) string {
	for _, start := range []string{"proxy_", "grpc_", "uwsgi_"} {
		name = strings.TrimPrefix(name, start)
	}
	return name
}
