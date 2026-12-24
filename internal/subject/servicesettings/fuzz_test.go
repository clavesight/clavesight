package servicesettings

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// FuzzRead gives every program's configuration the same text: a file on a
// scanned machine may hold anything.
func FuzzRead(f *testing.F) {
	f.Add("ssl = on\nssl_enable=YES\nTLSEngine on\ntls_eccurve = x\nbegin\n")
	f.Add("frontend w\n bind :1,[::1]:2 ssl curves\n}\n{\nremote x {\n ssl = no\n")
	f.Add("smtpd_tls_security_level = may\ntls_eecdh_auto_curves =\n  X\ninet_interfaces = <; ,\nlocal_interfaces = <;\n")
	f.Add("curves = X\n[a]\naccept = :1\noptions = -NO_\n[\nconfig = MaxProtocol:\nclient = yes\ntls-version-max\n")
	f.Add("ssl.engine=\"enable\"\nssl.openssl.ssl-conf-cmd=(\"Protocol\"=>\"-\",\"x\"\nserver.bind=\"\"\n")
	f.Add("https_port\nhttps_port : options tls-dh=:\ntls-port 1\nbind -\ntls-protocols\ncert\nec-curve-name\nlistening-ip\n")
	f.Add("{\n default_bind localhost\n}\na {\n tls {\n curves\n protocols x\n protocols tls1.2 tls1.2\n }\n}\ntls {\nbind\n}\n")
	f.Add("tls:\n  options:\n    a:\n      curvePreferences:\n      - X\n      maxVersion: [\n- - a: b\n\"x: y\n---\n")
	f.Add("[tls.options.\"a.b\"]\ncurvePreferences = [\n\"X\", #\n]\n[[x]]\n= [\n")
	f.Add("a: {\"@type\": x.DownstreamTlsContext, common_tls_context: {tls_params: {ecdh_curves: [X, *y], \"compliance_policies\": [FIPS_, ]}}}\nb: [{\n")
	f.Add("net: {tls: {mode: x, disabledProtocols: [TLS1_3, ]}, bindIp: }\nlisteners.ssl. = :\nssl_options.versions.1 =\nssl_options.supported_groups. = x\n")
	f.Add("ssl = { curveslist = { \"\", x }, protocol = \"\" }\nserver role = dc\ntls priority = :+:-\nSSLOptions Max\nListen :\n")
	f.Add("smtp inet n - n - - smtpd -o { a = b\n  -o smtpd_tls_wrappermode=yes -o tls_eecdh_auto_curves= -o\n[::1]:1 inet n - n - - smtpd }{ -oa=\n")
	files := []string{"/etc/nginx/nginx.conf", "/etc/apache2/apache2.conf", "/var/lib/pgsql/data/postgresql.conf",
		"/etc/my.cnf", "/etc/postfix/main.cf", "/etc/postfix/master.cf", "/etc/dovecot/dovecot.conf", "/etc/haproxy/haproxy.cfg",
		"/etc/exim/exim.conf", "/etc/proftpd.conf", "/etc/vsftpd.conf", "/etc/openldap/slapd.conf",
		"/etc/openvpn/a.conf", "/etc/stunnel/a.conf", "/etc/lighttpd/lighttpd.conf", "/etc/squid/squid.conf",
		"/etc/redis.conf", "/etc/valkey.conf", "/etc/turnserver.conf",
		"/etc/caddy/Caddyfile", "/etc/traefik/traefik.yml", "/etc/traefik/dynamic/a.toml", "/etc/envoy/envoy.yaml",
		"/etc/mongod.conf", "/etc/rabbitmq/rabbitmq.conf", "/etc/rabbitmq/conf.d/a.conf",
		"/etc/prosody/prosody.cfg.lua", "/etc/ejabberd/ejabberd.yml", "/etc/samba/smb.conf", "/etc/cups/cupsd.conf"}
	programs := []string{"nginx", "apache2", "postgres", "mariadbd", "postfix/master", "dovecot", "haproxy",
		"exim", "proftpd", "vsftpd", "slapd", "openvpn", "stunnel",
		"lighttpd", "squid", "redis-server", "valkey-server", "turnserver", "caddy", "traefik", "envoy", "mongod", "rabbitmq-server", "prosody", "ejabberdctl", "samba", "cupsd"}
	f.Fuzz(func(t *testing.T, text string) {
		root := t.TempDir()
		for _, program := range programs {
			write(t, root, "/usr/sbin/"+program, text)
		}
		for _, file := range files {
			write(t, root, file, text)
		}
		report := &hostreport.Report{ServiceSettings: Read(root)}
		Restrictions(report)
		for _, s := range report.ServiceSettings {
			VersionsNamed(s)
		}
	})
}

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
	f.Fuzz(func(t *testing.T, service, name, value, version string) {
		s := servicereport.Setting{Service: service, Name: name, Value: value, Version: version}
		report := &hostreport.Report{ServiceSettings: []servicereport.Setting{s}}
		Restrictions(report)
		Subject{}.Stacks(report)
		VersionsNamed(s)
	})
}
