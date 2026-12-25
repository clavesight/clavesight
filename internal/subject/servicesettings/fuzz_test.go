package servicesettings

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// FuzzJudge judges a setting from a results file, which people keep and
// edit.
func FuzzJudge(f *testing.F) {
	f.Add("Postfix", "tls_eecdh_auto_curves", "", "3.")
	f.Add("nginx", "ssl_conf_command", "Groups", "")
	f.Add("Exim", "tls_eccurve", "<;", "-1")
	f.Add("stunnel", "options", "-NO_", "")
	f.Add("OpenVPN", "tls-version-min", "", "")
	f.Add("lighttpd", "ssl.openssl.ssl-conf-cmd", "Protocol", "")
	f.Add("Squid", "https_port tls-dh", ":", "")
	f.Add("Caddy", "protocols", "tls1.2 {", "")
	f.Add("Traefik", "maxVersion", "{{", "")
	f.Add("Samba", "tls priority", ":+:-", "")
	f.Add("CUPS", "ssloptions", "MaxTLS", "")
	f.Add("Envoy", "compliance_policies", " ", "")
	f.Add("nginx", "ssl_ciphers", "HIGH:!aNULL@SECLEVEL=", "")
	f.Fuzz(func(t *testing.T, service, name, value, version string) {
		s := servicereport.Setting{Service: service, Name: name, Value: value, Version: version}
		report := &hostreport.Report{ServiceSettings: []servicereport.Setting{s}}
		Restrictions(report)
		Subject{}.Stacks(report)
		VersionsNamed(s)
		cipherFindings(s)
	})
}
