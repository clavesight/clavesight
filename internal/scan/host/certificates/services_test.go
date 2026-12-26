package certificates

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// TestServices: certificates named in services' configuration are found
// wherever they are, with the service that names them and its key.
func TestServices(t *testing.T) {
	root := t.TempDir()
	cert := func(name string) []byte { return certPEM(t, name, false) }

	// nginx: an include, a relative name, a name with a variable (skipped),
	// and a key file that is not there.
	write(t, root, "/etc/nginx/nginx.conf", []byte("http {\n  include /etc/nginx/sites/*.conf;\n}\n"))
	write(t, root, "/etc/nginx/sites/a.conf", []byte("server {\n  ssl_certificate /srv/tls/a.pem;\n  ssl_certificate_key /srv/tls/a.key;  # the key\n"+
		"  ssl_certificate certs/relative.pem;\n  ssl_certificate_key /srv/tls/missing.key;\n  ssl_certificate /srv/tls/$host.pem;\n  ssl_certificate_key $key;\n}\n"))
	write(t, root, "/srv/tls/a.pem", cert("a.example.test"))
	write(t, root, "/srv/tls/a.key", []byte("not read"))
	write(t, root, "/etc/nginx/certs/relative.pem", cert("relative.example.test"))

	// Apache: a chain file adds issuers only.
	write(t, root, "/etc/apache2/apache2.conf", []byte("IncludeOptional sites-enabled/*.conf\n"))
	write(t, root, "/etc/apache2/sites-enabled/ssl.conf", []byte("<VirtualHost *:443>\n SSLCertificateFile \"/srv/tls/apache.pem\"\n"+
		" SSLCertificateKeyFile /srv/tls/apache.key\n SSLCertificateChainFile /srv/tls/chain.pem\n</VirtualHost>\n"))
	write(t, root, "/srv/tls/apache.pem", cert("apache.example.test"))
	write(t, root, "/srv/tls/apache.key", []byte("not read"))
	write(t, root, "/srv/tls/chain.pem", certPEM(t, "Some Intermediate", true))

	// Postfix: chain_files, a list of two files, one holding the key too.
	write(t, root, "/etc/postfix/main.cf", []byte("smtpd_tls_chain_files = /srv/tls/mail.pem, /srv/tls/mail-ecdsa.pem\n"))
	write(t, root, "/srv/tls/mail.pem", append(cert("mail.example.test"), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")...))
	write(t, root, "/srv/tls/mail-ecdsa.pem", cert("mail-ecdsa.example.test"))

	// Dovecot: "ssl_cert = <file".
	write(t, root, "/etc/dovecot/dovecot.conf", []byte("!include conf.d/*.conf\n"))
	write(t, root, "/etc/dovecot/conf.d/10-ssl.conf", []byte("ssl_cert = </srv/tls/imap.pem\nssl_key = </srv/tls/imap.key\n"))
	write(t, root, "/srv/tls/imap.pem", cert("imap.example.test"))
	write(t, root, "/srv/tls/imap.key", []byte("not read"))

	// HAProxy: the file after "crt", on a bind line.
	write(t, root, "/etc/haproxy/haproxy.cfg", []byte("frontend f\n  bind :443 ssl crt /srv/tls/proxy.pem alpn h2\n"))
	write(t, root, "/srv/tls/proxy.pem", cert("proxy.example.test"))

	result := ReadFiles(root, nil)
	got := map[string]Own{}
	for _, own := range result.Certificates {
		got[own.Certificate.Subject.CommonName] = own
	}
	check := func(name, service, key string) {
		t.Helper()
		own, ok := got[name]
		if !ok || len(own.Services) != 1 || own.Services[0].Service != service || own.Key != key {
			t.Errorf("%s: %+v (want %s, key %q)", name, own, service, key)
		}
	}
	check("a.example.test", "nginx", KeyFile)
	check("relative.example.test", "nginx", KeyMissing) // names a key that is not there
	check("apache.example.test", "Apache", KeyFile)
	check("mail.example.test", "Postfix", KeyFile) // the key is in the file
	check("mail-ecdsa.example.test", "Postfix", KeyNotNamed)
	check("imap.example.test", "Dovecot", KeyFile)
	check("proxy.example.test", "HAProxy", KeyNotNamed)
	if got["a.example.test"].Services[0].Config != "/etc/nginx/sites/a.conf" {
		t.Errorf("config: %+v", got["a.example.test"].Services)
	}
	if len(result.Certificates) != 7 {
		t.Errorf("%d certificates, want 7", len(result.Certificates))
	}
	// The chain file's certificate is an issuer, not a certificate of the machine.
	if _, listed := got["Some Intermediate"]; listed {
		t.Error("the chain file's certificate was listed")
	}
	issuer := false
	for _, c := range result.Pool {
		issuer = issuer || c.Subject.CommonName == "Some Intermediate"
	}
	if !issuer {
		t.Error("the chain file's certificate is not in the pool")
	}

	// A named file that is not there is a problem, said once.
	write(t, root, "/etc/nginx/sites/b.conf", []byte("ssl_certificate /srv/tls/gone.pem;\n"))
	problems := strings.Join(ReadFiles(root, nil).Problems, "\n")
	if !strings.Contains(problems, "nginx (/etc/nginx/sites/b.conf) names the certificate file /srv/tls/gone.pem") {
		t.Errorf("problems: %q", problems)
	}
}

// A file that several lines name, as HAProxy's "bind" lines often do, has
// its problem said once. Another service's problem with it is still said.
func TestProblemsSaidOnce(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/local/etc/haproxy.conf", []byte("frontend a\n  bind :8009 ssl crt /srv/tls/gone.pem\n"+
		"frontend b\n  bind :9000 ssl crt /srv/tls/gone.pem\n  bind :9001 ssl crt /srv/tls/bad.pem\n"))
	write(t, root, "/etc/nginx/nginx.conf", []byte("ssl_certificate /srv/tls/gone.pem;\nssl_certificate /srv/tls/bad.pem;\n"))
	write(t, root, "/srv/tls/bad.pem", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))

	problems := ReadFiles(root, nil).Problems
	for _, want := range []string{
		"HAProxy (/usr/local/etc/haproxy.conf) names the certificate file /srv/tls/gone.pem",
		"nginx (/etc/nginx/nginx.conf) names the certificate file /srv/tls/gone.pem",
		"a certificate in /srv/tls/bad.pem could not be read",
	} {
		if n := strings.Count(strings.Join(problems, "\n"), want); n != 1 {
			t.Errorf("%q is said %d times, want once: %q", want, n, problems)
		}
	}
}

// TestServiceCertificateInUsualFolder: a certificate in a usual folder that
// a service also names is listed once, with the service.
func TestServiceCertificateInUsualFolder(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/pki/tls/certs/web.crt", certPEM(t, "web.example.test", false))
	write(t, root, "/etc/httpd/conf/httpd.conf", []byte("SSLCertificateFile /etc/pki/tls/certs/web.crt\nSSLCertificateKeyFile /etc/pki/tls/private/web.key\n"))
	write(t, root, "/etc/pki/tls/private/web.key", []byte("not read"))
	result := ReadFiles(root, nil)
	if len(result.Certificates) != 1 || len(result.Certificates[0].Services) != 1 || result.Certificates[0].Services[0].Service != "Apache" {
		t.Errorf("%+v", result.Certificates)
	}
}

// TestMoreServices: PostgreSQL (names under its data folder), MariaDB (only
// the server's sections), Exim (macros), OpenLDAP (cn=config and
// slapd.conf), Prosody (a Lua table) and Cockpit (the last file of a folder).
func TestMoreServices(t *testing.T) {
	root := t.TempDir()
	cert := func(name string) []byte { return certPEM(t, name, false) }
	key := []byte("not read")

	// PostgreSQL: a relative name is under data_directory.
	write(t, root, "/etc/postgresql/17/main/postgresql.conf", []byte(
		"data_directory = '/var/lib/postgresql/17/main'\nssl = on\nssl_cert_file = 'server.crt'\nssl_key_file = 'server.key'  # key\n"))
	write(t, root, "/var/lib/postgresql/17/main/server.crt", cert("pg.example.test"))
	write(t, root, "/var/lib/postgresql/17/main/server.key", key)

	// MariaDB: the same words under [client] name the client's certificate.
	write(t, root, "/etc/mysql/my.cnf", []byte("!includedir /etc/mysql/conf.d/\n"))
	write(t, root, "/etc/mysql/conf.d/ssl.cnf", []byte(
		"[client]\nssl-cert = /srv/tls/client.pem\n[mariadb-10.6]\nssl-cert = /srv/tls/db.pem\nssl_key = /srv/tls/db.key\n"))
	write(t, root, "/srv/tls/client.pem", cert("dbclient.example.test"))
	write(t, root, "/srv/tls/db.pem", cert("db.example.test"))
	write(t, root, "/srv/tls/db.key", key)

	// Exim: Debian's macros; an undefined one is skipped.
	write(t, root, "/var/lib/exim4/config.autogenerated", []byte(
		"CONFDIR = /etc/exim4\n.ifdef MAIN_TLS_CERTKEY\ntls_certificate = MAIN_TLS_CERTKEY\n.else\nMAIN_TLS_CERTIFICATE = CONFDIR/exim.crt\n"+
			"tls_certificate = MAIN_TLS_CERTIFICATE\n.endif\nMAIN_TLS_PRIVATEKEY = CONFDIR/exim.key\ntls_privatekey = MAIN_TLS_PRIVATEKEY\n"))
	write(t, root, "/etc/exim4/exim.crt", cert("exim.example.test"))
	write(t, root, "/etc/exim4/exim.key", key)

	// OpenLDAP: cn=config and slapd.conf.
	write(t, root, "/etc/ldap/slapd.d/cn=config.ldif", []byte(
		"dn: cn=config\nolcTLSCertificateFile: /srv/tls/ldap.pem\nolcTLSCertificateKeyFile: /srv/tls/ldap.key\n"))
	write(t, root, "/srv/tls/ldap.pem", cert("ldap.example.test"))
	write(t, root, "/srv/tls/ldap.key", key)
	write(t, root, "/etc/openldap/slapd.conf", []byte("TLSCertificateFile /srv/tls/old-ldap.pem\nTLSCertificateKeyFile /srv/tls/ldap.key\n"))
	write(t, root, "/srv/tls/old-ldap.pem", cert("oldldap.example.test"))

	// Prosody: a Lua table, with a comma after each value.
	write(t, root, "/etc/prosody/prosody.cfg.lua", []byte(
		"ssl = {\n  key = \"/srv/tls/xmpp.key\";\n  certificate = \"/srv/tls/xmpp.pem\";\n}\nInclude \"conf.d/*.cfg.lua\"\n"))
	write(t, root, "/srv/tls/xmpp.pem", cert("xmpp.example.test"))
	write(t, root, "/srv/tls/xmpp.key", key)

	// Cockpit: the last .cert in name order, its key beside it.
	write(t, root, "/etc/cockpit/ws-certs.d/0-self-signed.cert", cert("cockpit-old.example.test"))
	write(t, root, "/etc/cockpit/ws-certs.d/10-site.cert", cert("cockpit.example.test"))
	write(t, root, "/etc/cockpit/ws-certs.d/10-site.key", key)

	got := map[string]Own{}
	for _, own := range ReadFiles(root, nil).Certificates {
		got[own.Certificate.Subject.CommonName] = own
	}
	check := func(name, service, wantKey string) {
		t.Helper()
		own, ok := got[name]
		if !ok || len(own.Services) != 1 || own.Services[0].Service != service || own.Key != wantKey {
			t.Errorf("%s: %+v (want %s, key %q)", name, own, service, wantKey)
		}
	}
	check("pg.example.test", "PostgreSQL", KeyFile)
	check("db.example.test", "MariaDB/MySQL", KeyFile)
	check("exim.example.test", "Exim", KeyFile)
	check("ldap.example.test", "OpenLDAP (slapd)", KeyFile)
	check("oldldap.example.test", "OpenLDAP (slapd)", KeyFile)
	check("xmpp.example.test", "Prosody", KeyFile)
	check("cockpit.example.test", "Cockpit", KeyFile)
	if own := got["dbclient.example.test"]; len(own.Services) != 0 {
		t.Errorf("the client's own certificate is not the server's: %+v", own.Services)
	}
	if own := got["cockpit-old.example.test"]; len(own.Services) != 0 {
		t.Errorf("only the last Cockpit file is used: %+v", own.Services)
	}
	if got["xmpp.example.test"].Services[0].Port != 5222 {
		t.Errorf("Prosody's port: %+v", got["xmpp.example.test"].Services)
	}
}

// TestLastCertificateWins: PostgreSQL's postgresql.conf names a default
// certificate, a file included from it another, and the later one is used.
func TestLastCertificateWins(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/postgresql/17/main/postgresql.conf", []byte(
		"ssl = on\nssl_cert_file = '/srv/tls/default.pem'\nssl_key_file = '/srv/tls/default.key'\ninclude_dir = 'conf.d'\n"))
	write(t, root, "/etc/postgresql/17/main/conf.d/ssl.conf", []byte("ssl_cert_file = '/srv/tls/own.pem'\n"))
	write(t, root, "/srv/tls/default.pem", certPEM(t, "default.example.test", false))
	write(t, root, "/srv/tls/own.pem", certPEM(t, "own.example.test", false))
	uses := ReadServices(root)
	if len(uses) != 1 || uses[0].Certificate != "/srv/tls/own.pem" || uses[0].Key != "/srv/tls/default.key" {
		t.Errorf("want only own.pem with the key named earlier, got %+v", uses)
	}

	// What follows the include line wins over the file it names.
	write(t, root, "/etc/postgresql/17/main/postgresql.conf", []byte(
		"ssl = on\ninclude_dir = 'conf.d'\nssl_cert_file = '/srv/tls/default.pem'\nssl_key_file = '/srv/tls/default.key'\n"))
	uses = ReadServices(root)
	if len(uses) != 1 || uses[0].Certificate != "/srv/tls/default.pem" || uses[0].Key != "/srv/tls/default.key" {
		t.Errorf("want only default.pem, got %+v", uses)
	}
}

// TestPostgreSQLDefaultCertificate: with "ssl = on" and no certificate named,
// PostgreSQL uses server.crt in its data folder; with ssl off, nothing.
func TestPostgreSQLDefaultCertificate(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/var/lib/pgsql/data/postgresql.conf", []byte("#ssl = off\nssl = on\n"))
	write(t, root, "/var/lib/pgsql/data/server.crt", certPEM(t, "pgdefault.example.test", false))
	write(t, root, "/var/lib/pgsql/data/server.key", []byte("not read"))
	uses := ReadServices(root)
	if len(uses) != 1 || uses[0].Certificate != "/var/lib/pgsql/data/server.crt" || uses[0].Key != "/var/lib/pgsql/data/server.key" {
		t.Errorf("want the default files, got %+v", uses)
	}
	write(t, root, "/var/lib/pgsql/data/postgresql.conf", []byte("ssl = on\nssl = off\n"))
	if uses := ReadServices(root); len(uses) != 0 {
		t.Errorf("ssl off should give nothing, got %+v", uses)
	}
}

// TestNetworkServices: Mosquitto, vsftpd, ProFTPD, Samba, Squid and MySQL 8's
// own certificate.
func TestNetworkServices(t *testing.T) {
	root := t.TempDir()
	cert := func(name string) []byte { return certPEM(t, name, false) }
	key := []byte("not read")

	write(t, root, "/etc/mosquitto/mosquitto.conf", []byte("include_dir /etc/mosquitto/conf.d\n"))
	write(t, root, "/etc/mosquitto/conf.d/tls.conf", []byte("listener 8883\ncertfile /srv/tls/mqtt.pem\nkeyfile /srv/tls/mqtt.key\n"))
	write(t, root, "/srv/tls/mqtt.pem", cert("mqtt.example.test"))
	write(t, root, "/srv/tls/mqtt.key", key)

	// vsftpd: used only with ssl_enable=YES.
	write(t, root, "/etc/vsftpd.conf", []byte("ssl_enable=YES\nrsa_cert_file=/srv/tls/ftp.pem\nrsa_private_key_file=/srv/tls/ftp.key\n"))
	write(t, root, "/srv/tls/ftp.pem", cert("ftp.example.test"))
	write(t, root, "/srv/tls/ftp.key", key)

	write(t, root, "/etc/proftpd/proftpd.conf", []byte("TLSRSACertificateFile /srv/tls/proftpd.pem\nTLSRSACertificateKeyFile /srv/tls/proftpd.key\n"))
	write(t, root, "/srv/tls/proftpd.pem", cert("proftpd.example.test"))
	write(t, root, "/srv/tls/proftpd.key", key)

	write(t, root, "/etc/samba/smb.conf", []byte("[global]\n   tls certfile = /srv/tls/smb.pem\n   tls keyfile = /srv/tls/smb.key\n   tls cafile = /srv/tls/ca.pem\n"))
	write(t, root, "/srv/tls/smb.pem", cert("smb.example.test"))
	write(t, root, "/srv/tls/smb.key", key)

	write(t, root, "/etc/squid/squid.conf", []byte("http_port 3128\nhttps_port 3129 tls-cert=/srv/tls/squid.pem tls-key=/srv/tls/squid.key\n"))
	write(t, root, "/srv/tls/squid.pem", cert("squid.example.test"))
	write(t, root, "/srv/tls/squid.key", key)

	// MySQL 8: no certificate named, its own file in the data folder.
	write(t, root, "/etc/mysql/my.cnf", []byte("[mysqld]\nbind-address = 0.0.0.0\n"))
	write(t, root, "/var/lib/mysql/server-cert.pem", cert("mysql.example.test"))
	write(t, root, "/var/lib/mysql/server-key.pem", key)

	// FreeBSD: the data folder is elsewhere and there is no my.cnf, but
	// Samba's file under a second root shows the same rule for no config.
	other := t.TempDir()
	write(t, other, "/var/db/mysql/server-cert.pem", cert("bsdmysql.example.test"))
	write(t, other, "/var/db/mysql/server-key.pem", key)
	if uses := ReadServices(other); len(uses) != 1 || uses[0].Service != "MariaDB/MySQL" || uses[0].Key == "" {
		t.Errorf("MySQL without a my.cnf: %+v", uses)
	}

	// coturn, as Jitsi Meet installs it.
	write(t, root, "/etc/turnserver.conf", []byte("listening-port=3478\n#cert=/usr/local/etc/old.pem\ncert=/srv/tls/turn.pem\npkey=/srv/tls/turn.key\n"))
	write(t, root, "/srv/tls/turn.pem", cert("turn.example.test"))
	write(t, root, "/srv/tls/turn.key", key)

	// stunnel, for all its services and for one of them.
	write(t, root, "/etc/stunnel/mail.conf", []byte("cert = /srv/tls/stunnel.pem\nkey = /srv/tls/stunnel.key\n[imaps]\naccept = 993\nconnect = 143\n"))
	write(t, root, "/etc/stunnel/web.conf", []byte("[web]\naccept = 8443\ncert = /srv/tls/stunnel-web.pem\nkey = /srv/tls/stunnel.key\n"))
	write(t, root, "/srv/tls/stunnel.pem", cert("stunnel.example.test"))
	write(t, root, "/srv/tls/stunnel-web.pem", cert("stunnel-web.example.test"))
	write(t, root, "/srv/tls/stunnel.key", key)

	// lighttpd names its files with a variable.
	write(t, root, "/etc/lighttpd/lighttpd.conf", []byte("var.tls = \"/srv/tls\"\nssl.pemfile = tls + \"/lighttpd.pem\"\nssl.privkey = tls + \"/lighttpd.key\"\n"))
	write(t, root, "/srv/tls/lighttpd.pem", cert("lighttpd.example.test"))
	write(t, root, "/srv/tls/lighttpd.key", key)

	// Redis: names under the folder it works in. Valkey: a client's too.
	write(t, root, "/etc/redis/redis.conf", []byte("dir /var/lib/redis\ntls-port 6379\ntls-cert-file tls/redis.pem\ntls-key-file tls/redis.key\n"))
	write(t, root, "/var/lib/redis/tls/redis.pem", cert("redis.example.test"))
	write(t, root, "/var/lib/redis/tls/redis.key", key)
	write(t, root, "/etc/valkey/valkey.conf", []byte("tls-cert-file /srv/tls/valkey.pem\ntls-key-file /srv/tls/valkey.key\ntls-client-cert-file /srv/tls/valkey-client.pem\ntls-client-key-file /srv/tls/valkey.key\n"))
	write(t, root, "/srv/tls/valkey.pem", cert("valkey.example.test"))
	write(t, root, "/srv/tls/valkey-client.pem", cert("valkey-client.example.test"))
	write(t, root, "/srv/tls/valkey.key", key)

	// Prosody's certs folder, with both layouts.
	write(t, root, "/etc/prosody/prosody.cfg.lua", []byte("VirtualHost \"a.example.test\"\n"))
	write(t, root, "/etc/prosody/certs/a.example.test.crt", cert("a.example.test"))
	write(t, root, "/etc/prosody/certs/a.example.test.key", key)
	write(t, root, "/etc/prosody/certs/b.example.test/fullchain.pem", cert("b.example.test"))
	write(t, root, "/etc/prosody/certs/b.example.test/privkey.pem", key)

	got := map[string]Own{}
	for _, own := range ReadFiles(root, nil).Certificates {
		got[own.Certificate.Subject.CommonName] = own
	}
	for name, service := range map[string]string{
		"a.example.test": "Prosody", "b.example.test": "Prosody", "mqtt.example.test": "Mosquitto", "turn.example.test": "coturn", "ftp.example.test": "vsftpd", "proftpd.example.test": "ProFTPD",
		"smb.example.test": "Samba", "squid.example.test": "Squid", "mysql.example.test": "MariaDB/MySQL",
		"stunnel.example.test": "stunnel", "stunnel-web.example.test": "stunnel", "lighttpd.example.test": "lighttpd",
		"redis.example.test": "Redis", "valkey.example.test": "Valkey", "valkey-client.example.test": "Valkey",
	} {
		own, ok := got[name]
		if !ok || len(own.Services) != 1 || own.Services[0].Service != service || own.Key != KeyFile {
			t.Errorf("%s: %+v (want %s with a key)", name, own, service)
		}
	}

	// vsftpd with SSL off names a certificate but does not use it.
	write(t, root, "/etc/vsftpd.conf", []byte("ssl_enable=NO\nrsa_cert_file=/srv/tls/ftp.pem\n"))
	for _, use := range ReadServices(root) {
		if use.Service == "vsftpd" {
			t.Errorf("vsftpd with ssl_enable=NO: %+v", use)
		}
	}
}

// TestLinksInsideTheRoot: in a container's file system a link starting with
// "/" means the container's own file (a Docker secret), not this machine's.
func TestLinksInsideTheRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links starting with / in another system's files are followed only where such files are scanned, not on Windows")
	}
	root := t.TempDir()
	write(t, root, "/etc/nginx/nginx.conf", []byte("ssl_certificate /etc/nginx/ssl/cert.pem;\nssl_certificate_key /etc/nginx/ssl/key.pem;\n"))
	write(t, root, "/run/secrets/cert", certPEM(t, "secret.example.test", false))
	write(t, root, "/run/secrets/key", []byte("not read"))
	os.MkdirAll(filepath.Join(root, "etc/nginx/ssl"), 0o755)
	for name, target := range map[string]string{"cert.pem": "/run/secrets/cert", "key.pem": "/run/secrets/key"} {
		if err := os.Symlink(target, filepath.Join(root, "etc/nginx/ssl", name)); err != nil {
			t.Skip("links cannot be made here:", err)
		}
	}
	found := false
	for _, own := range ReadFiles(root, nil).Certificates {
		if own.Certificate.Subject.CommonName == "secret.example.test" {
			found = len(own.Services) == 1 && own.Services[0].Service == "nginx" && own.Key == KeyFile
		}
	}
	if !found {
		t.Error("the certificate behind an absolute link inside the root was not found with its key and service")
	}
}

// Certificates in lines, YAML and TOML, and those Caddy gets itself.
func TestProxyServices(t *testing.T) {
	root := t.TempDir()
	const context = `"@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.`
	for file, text := range map[string]string{
		"/etc/caddy/Caddyfile":             "a.test {\n tls /srv/caddy.pem /srv/caddy.key {\n  curves x25519\n }\n}\nb.test, *.c.test {\n tls internal\n}\nd.test {\n tls {$CERT} {$KEY}\n}\ne.test {\n tls e.pem e.key\n}\n",
		"/etc/traefik/traefik.yml":         "entryPoints:\n  w:\n    address: :443\n",
		"/etc/traefik/dynamic/a.yml":       "tls:\n  certificates:\n    - certFile: /srv/t1.pem\n      keyFile: /srv/t1.key\n    - certFile: /srv/t2.pem\n      keyFile: /srv/t2.key\n",
		"/etc/traefik/dynamic/b.toml":      "[tls.stores.default.defaultCertificate]\ncertFile = \"/srv/t3.pem\"\nkeyFile = \"/srv/t3.key\"\n",
		"/etc/mongod.conf":                 "net:\n  tls:\n    mode: requireTLS\n    certificateKeyFile: /srv/m.pem\n",
		"/etc/mongos.conf":                 "net:\n  ssl: {mode: disabled, PEMKeyFile: /srv/unused.pem}\n",
		"/etc/rabbitmq/conf.d/10-tls.conf": "ssl_options.certfile = /srv/r.pem\nssl_options.keyfile = /srv/r.key\n",
		"/etc/rabbitmq/advanced.config":    "[{rabbitmq_management, [{ssl_config, [{port, 15671}, {certfile, \"/srv/p.pem\"}, {keyfile, \"/srv/p.key\"}]}]}].",
		"/etc/envoy/envoy.yaml": "a:\n  " + context + "DownstreamTlsContext\n  common_tls_context:\n    tls_certificates:\n    - certificate_chain: { filename: /srv/e1.pem }\n      private_key: { filename: /srv/e1.key }\n" +
			"b: { " + context + "UpstreamTlsContext, common_tls_context: { tls_certificates: [ { certificate_chain: { filename: /srv/client.pem } } ] } }\n" +
			"b2: { " + context + "QuicUpstreamTransport, upstream_tls_context: { common_tls_context: { tls_certificates: [ { certificate_chain: { filename: /srv/client3.pem } } ] } } }\n" +
			"c: { \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicDownstreamTransport, downstream_tls_context: { common_tls_context: { " +
			"tls_certificates: [ { certificate_chain: { filename: /srv/e2.pem }, private_key: { filename: /srv/e2.key } } ] } } }\n" +
			"d: { " + context + "DownstreamTlsContext, common_tls_context: { tls_certificate_sds_secret_configs: [ { sds_config: { path_config_source: { path: /etc/envoy/sds.yaml } } } ] } }\n" +
			"e: { " + context + "UpstreamTlsContext, common_tls_context: { tls_certificate_sds_secret_configs: [ { sds_config: { path: /etc/envoy/client.yaml } } ] } }\n",
		"/etc/envoy/sds.yaml":    "resources:\n- name: s\n  tls_certificate: { certificate_chain: { filename: /srv/e3.pem }, private_key: { filename: /srv/e3.key } }\n",
		"/etc/envoy/client.yaml": "resources:\n- name: s\n  tls_certificate: { certificate_chain: { filename: /srv/client4.pem }, private_key: { filename: /srv/client4.key } }\n",
	} {
		write(t, root, file, []byte(text))
	}
	got := []string{}
	const store = "/var/lib/caddy/.local/share/caddy/certificates/acme/"
	for _, name := range []string{"b.test", "wildcard_.c.test", "gone.test"} {
		write(t, root, store+name+"/"+name+".crt", nil)
	}
	for _, use := range ReadServices(root) {
		got = append(got, use.Service+" "+use.Config+" "+use.Certificate+" "+use.Key)
	}
	want := []string{
		"RabbitMQ /etc/rabbitmq/conf.d/10-tls.conf /srv/r.pem /srv/r.key",
		"RabbitMQ /etc/rabbitmq/advanced.config /srv/p.pem /srv/p.key",
		"Caddy /etc/caddy/Caddyfile /srv/caddy.pem /srv/caddy.key",
		"Caddy /etc/caddy/Caddyfile " + store + "b.test/b.test.crt " + store + "b.test/b.test.key",
		"Caddy /etc/caddy/Caddyfile " + store + "wildcard_.c.test/wildcard_.c.test.crt " + store + "wildcard_.c.test/wildcard_.c.test.key",
		"Traefik /etc/traefik/dynamic/a.yml /srv/t1.pem /srv/t1.key",
		"Traefik /etc/traefik/dynamic/a.yml /srv/t2.pem /srv/t2.key",
		"Traefik /etc/traefik/dynamic/b.toml /srv/t3.pem /srv/t3.key",
		"Envoy /etc/envoy/envoy.yaml /srv/e1.pem /srv/e1.key",
		"Envoy /etc/envoy/envoy.yaml /srv/e2.pem /srv/e2.key",
		"Envoy /etc/envoy/sds.yaml /srv/e3.pem /srv/e3.key",
		"MongoDB /etc/mongod.conf /srv/m.pem ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestNamedFiles: certificates that are named in settings files a service was told of when
// it was started. One found already gets the service, and is not listed twice.
func TestNamedFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ssl/certs/known.pem", certPEM(t, "known.example.test", false))
	write(t, root, "/s/other.pem", certPEM(t, "other.example.test", false))
	write(t, root, "/s/other.key", []byte("not read"))
	write(t, root, "/s/n.conf", []byte("http { server { ssl_certificate /etc/ssl/certs/known.pem; } }"))
	write(t, root, "/s/caddy", []byte("https://a.example {\n  tls /s/other.pem /s/other.key\n}\n"))
	write(t, root, "/s/e.yaml", []byte("static_resources:\n  listeners:\n  - filter_chains:\n    - transport_socket:\n        typed_config:\n          \"@type\": x.DownstreamTlsContext\n"+
		"          common_tls_context:\n            tls_certificates:\n            - certificate_chain: { filename: /s/other.pem }\n"))
	write(t, root, "/s/a.conf", []byte("<VirtualHost *:443>\nSSLCertificateFile /s/other.pem\n</VirtualHost>\n"))
	write(t, root, "/s/m.conf", []byte("listener 8883\ncertfile /s/other.pem\nkeyfile /s/other.key\n"))
	write(t, root, "/s/s.conf", []byte("[x]\naccept = 444\ncert = /s/other.pem\nkey = /s/other.key\n"))
	start := func(file string) []serviceconf.NamedStart { return []serviceconf.NamedStart{{Files: []string{file}}} }
	result := ReadFiles(root, nil)
	result.AddNamed(root, serviceconf.Named{"nginx": start("/s/n.conf"), "Caddy": start("/s/caddy"), "Envoy": start("/s/e.yaml"),
		"Apache": start("/s/a.conf"), "Mosquitto": start("/s/m.conf"), "stunnel": start("/s/s.conf")})
	got := []string{}
	for _, own := range result.Certificates {
		line := own.Certificate.Subject.CommonName + " " + own.Key
		for _, use := range own.Services {
			line += " " + use.Service + " " + use.Config
		}
		got = append(got, line)
	}
	want := []string{"known.example.test no key file found next to it nginx /s/n.conf", "other.example.test " + KeyFile + " Apache /s/a.conf Mosquitto /s/m.conf stunnel /s/s.conf Caddy /s/caddy Envoy /s/e.yaml"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
