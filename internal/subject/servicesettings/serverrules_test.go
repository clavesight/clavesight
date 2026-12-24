package servicesettings

import (
	"testing"
)

func TestHAProxyAddresses(t *testing.T) {
	for address, local := range map[string]bool{
		"*:443": false, ":443": false, "443": false, "192.0.2.1:443": false, "[2001:db8::1]:443": false,
		"127.0.0.1:443": true, "[::1]:443": true, "localhost:443": true, "[::1]:443,:8443": false,
		"/run/haproxy.sock": true, "unix@/run/haproxy.sock": true, "abns@name": true,
		"ipv4@127.0.0.1:443": true, "ipv4@:443": false, "quic4@192.0.2.1:443": false, "ipv6@[::1]:443": true,
		"127.0.0.1:1,/run/x,::1:2": true, "fd@3": false,
	} {
		if got := localBind(address); got != local {
			t.Errorf("%s: local %t, want %t", address, got, local)
		}
	}
}

func TestHAProxyLines(t *testing.T) {
	const program, config = "/usr/sbin/haproxy", "/etc/haproxy/haproxy.cfg"
	const bind = "frontend w\n bind :443 ssl crt /x\n"
	expect(t, "one address of several open", map[string]string{program: "", config: "global\n ssl-default-bind-curves prime256v1\n" +
		"frontend w\n bind :443 ssl crt /x\n bind 127.0.0.1:444 ssl crt /x\n"}, "ssl-default-bind-curves prime256v1 restricts")
	expect(t, "nothing given", map[string]string{program: "", config: "global\n ssl-default-bind-curves\n" + bind})
	expect(t, "TLS 1.3 as the highest", map[string]string{program: "", config: "global\n ssl-default-bind-options ssl-max-ver TLSv1.3\n" + bind},
		"ssl-max-ver TLSv1.3")
	// "server" lines are for what is behind HAProxy.
	expect(t, "a server's own", map[string]string{program: "", config: bind + "backend b\n server s 192.0.2.1:443 ssl curves prime256v1\n"})
}

func TestNginxDefaults(t *testing.T) {
	const program, config = "/usr/sbin/nginx", "/etc/nginx/nginx.conf"
	const old = "x nginx/1.22.1\x00"
	defaults := "ssl_protocols " + nginxOldVersions + " default restricts"
	expect(t, "no TLS", map[string]string{program: old, config: "server {\n listen 80;\n}\n"})
	expect(t, "a certificate in an included file only", map[string]string{program: old,
		config: "http {\n include sites/*;\n}\n", "/etc/nginx/sites/a": "server {\n ssl_certificate /x;\n}\n"}, defaults)
	expect(t, "another setting", map[string]string{program: old, "/etc/os-release": "NAME=Debian\nPRETTY_NAME=\"rhel fedora\"\n",
		config: "server {\n ssl_certificate /x;\n ssl_ciphers HIGH;\n}\n"}, "ssl_ciphers HIGH", defaults)
	expect(t, "Fedora", map[string]string{program: old, "/etc/os-release": "ID=fedora\n", config: "ssl_certificate /x;\n"})
	expect(t, "Red Hat", map[string]string{program: old, "/etc/os-release": "ID=\"rhel\"\n", config: "ssl_certificate /x;\n"})
	expect(t, "no version in the program", map[string]string{program: "x", config: "ssl_certificate /x;\n"})
	expect(t, "OpenSSL's commands", map[string]string{program: "x", config: "ssl_conf_command Groups $g;\nssl_conf_command Options PrioritizeChaCha;\n" +
		"ssl_conf_command Groups;\nssl_conf_command MaxProtocol TLSv1.3;\nssl_ciphers \"\";\nssl_protocols $p;\n"},
		"ssl_conf_command Groups $g", "ssl_conf_command MaxProtocol TLSv1.3", "ssl_protocols $p")
}

func TestApacheVariable(t *testing.T) {
	expect(t, "a variable", map[string]string{"/usr/sbin/httpd": "", "/etc/httpd/conf/httpd.conf": "SSLProtocol ${versions}\n"},
		"sslprotocol ${versions}")
}

// The last line counts, an included file's being where the include line
// stands (tried with MariaDB 11).
func TestMySQLFiles(t *testing.T) {
	expect(t, "after the include line", map[string]string{"/usr/sbin/mariadbd": "",
		"/etc/my.cnf":         "[mysqld]\ntls_version = TLSv1.3\n!includedir /etc/my.cnf.d\n[mysqld]\nbind-address = 127.0.0.1\n",
		"/etc/my.cnf.d/a.cnf": "[mysqld]\ntls_version = TLSv1.2\nbind-address = 0.0.0.0\n"},
		"tls_version TLSv1.2 local restricts")

	const program, builtIn = "/usr/sbin/mysqld", "key_exchange_groups P-256, P-384, P-521 default restricts"
	history := func(version string) string {
		return `{"upgrade_history":[{"version":"5.7.1"},{"version":"` + version + `"}]}`
	}
	expect(t, "another data folder", map[string]string{program: "", "/etc/my.cnf": "[mysqld]\ndatadir = /srv/db\n",
		"/srv/db/mysql_upgrade_history": history("8.0.40")}, builtIn)
	expect(t, "not in the folder it names", map[string]string{program: "", "/etc/my.cnf": "[mysqld]\ndatadir = /srv/db\n",
		"/var/lib/mysql/mysql_upgrade_history": history("8.0.40")})
	expect(t, "MySQL 9", map[string]string{program: "", "/var/lib/mysql/mysql_upgrade_history": history("9.1.0")}, builtIn)
	expect(t, "MySQL 26", map[string]string{program: "", "/var/lib/mysql/mysql_upgrade_history": history("26.7.0")})
	for value, want := range map[string]string{"X25519:secp256r1": " restricts", "X25519MLKEM768:X25519": ""} {
		expect(t, value, map[string]string{program: "", "/var/lib/mysql/mysql_upgrade_history": history("26.7.0"),
			"/etc/my.cnf": "[mysqld]\ntls-kex = " + value + "\n"}, "tls_kex "+value+want)
	}
	expect(t, "no groups named", map[string]string{program: "", "/etc/my.cnf": "[mysqld]\ntls_kex =\n"}, "tls_kex ")
	for name, text := range map[string]string{"damaged": "{", "empty": `{"upgrade_history":[]}`} {
		expect(t, name, map[string]string{program: "", "/var/lib/mysql/mysql_upgrade_history": text})
	}
	expect(t, "MariaDB has no such list", map[string]string{"/usr/sbin/mariadbd": "", "/var/lib/mysql/mysql_upgrade_history": history("8.0.40")})
	expect(t, "open", map[string]string{"/usr/sbin/mariadbd": "", "/etc/my.cnf": "[mysqld]\nbind-address = 0.0.0.0\ntls_version = TLSv1.2,TLSv1.3\n"},
		"tls_version TLSv1.2,TLSv1.3")
}

// What the built-in list is said to be in is the file the settings are in, or
// the data folder if there is none.
func TestMySQLPlace(t *testing.T) {
	const history = `{"upgrade_history":[{"version":"8.4.0"}]}`
	for config, want := range map[string]string{"": "/var/lib/mysql", "[mysqld]\nport = 3306\n": "/etc/mysql/my.cnf"} {
		root := t.TempDir()
		write(t, root, "/usr/sbin/mysqld", "")
		write(t, root, "/var/lib/mysql/mysql_upgrade_history", history)
		if config != "" {
			write(t, root, "/etc/mysql/my.cnf", config)
			write(t, root, "/etc/my.cnf", config)
		}
		if got := Read(root); len(got) != 1 || got[0].File != want {
			t.Errorf("got %+v, want it in %s", got, want)
		}
	}
}

func TestPostgreSQLFiles(t *testing.T) {
	const program, main, data = "/usr/lib/postgresql/17/bin/postgres", "/etc/postgresql/17/main/postgresql.conf", "/srv/pg"
	const on = "ssl = on\nlisten_addresses = '*'\n"
	oldList := "ssl_ecdh_curve prime256v1 default restricts"
	expect(t, "Debian's folder gives the version", map[string]string{program: "", main: on}, oldList)
	expect(t, "all that is kept", map[string]string{program: "", main: on +
		"ssl_min_protocol_version = 'TLSv1.2'\nssl_max_protocol_version = 'TLSv1.2'\nssl_ciphers = 'HIGH'\n"},
		oldList, "ssl_min_protocol_version TLSv1.2", "ssl_max_protocol_version TLSv1.2 restricts", "ssl_ciphers HIGH")
	expect(t, "ALTER SYSTEM, in another data folder", map[string]string{program: "", main: "data_directory = '" + data + "'\nlisten_addresses = '*'\n",
		data + "/postgresql.auto.conf": "ssl = 'on'\nssl_ecdh_curve = 'secp384r1'\n"}, "ssl_ecdh_curve secp384r1 restricts")
	expect(t, "a folder that is not a whole path", map[string]string{program: "", main: on + "data_directory = 'x'\n"}, oldList)
	expect(t, "local", map[string]string{program: "", main: "ssl = on\nlisten_addresses = 'localhost'\n"},
		"ssl_ecdh_curve prime256v1 default local restricts")

	// With no version to be told, only what is written is shown.
	const red = "/var/lib/pgsql/data/postgresql.conf"
	expect(t, "no version, nothing written", map[string]string{"/usr/bin/postgres": "", red: on})
	expect(t, "no version", map[string]string{"/usr/bin/postgres": "", red: on + "ssl_ecdh_curve = 'prime256v1'\nssl_groups = 'X25519MLKEM768'\n"},
		"ssl_groups X25519MLKEM768", "ssl_ecdh_curve prime256v1 restricts")
	expect(t, "a version file that says nothing", map[string]string{"/usr/bin/postgres": "", red: on, "/var/lib/pgsql/data/PG_VERSION": "\n"})
}

func TestOpenLDAPNoTLS(t *testing.T) {
	const program, config = "/usr/sbin/slapd", "/etc/openldap/slapd.conf"
	expect(t, "no certificate", map[string]string{program: "", config: "TLSECName prime256v1\n"})
	expect(t, "nothing given", map[string]string{program: "", config: "TLSCertificateFile /x\nTLSECName\nTLSCipherSuite HIGH\n"}, "tlsciphersuite HIGH")
}

func TestProFTPDEngine(t *testing.T) {
	const program, config = "/usr/sbin/proftpd", "/etc/proftpd.conf"
	expect(t, "said to be off", map[string]string{program: "", config: "TLSEngine off\nTLSECDHCurve prime256v1\n"})
	expect(t, "on for one server", map[string]string{program: "", config: "TLSEngine on\nTLSECDHCurve\n<VirtualHost a>\nTLSEngine off\n</VirtualHost>\nTLSCipherSuite HIGH\n"},
		"tlsciphersuite HIGH")
}

func TestVsftpdListening(t *testing.T) {
	const program, config = "/usr/sbin/vsftpd", "/etc/vsftpd.conf"
	const off = "ssl_enable=YES\nssl_tlsv1_3=NO\n"
	open, local := "ssl_tlsv1_3 NO restricts", "ssl_tlsv1_3 NO local restricts"
	for lines, want := range map[string]string{
		"":                                       open, // inetd listens, and says nothing here
		"listen=YES\n":                           open,
		"listen=YES\nlisten_address=192.0.2.1\n": open,
		"listen_ipv6=YES\nlisten_address6=::1\n": local,
		"listen=YES\nlisten_address=127.0.0.1\nlisten_ipv6=YES\n": open,
		"listen=YES\nlisten_address=127.0.0.1\nlisten_ipv6=NO\n":  local,
	} {
		expect(t, lines, map[string]string{program: "", config: off + lines}, want)
	}
	expect(t, "in the file's order", map[string]string{program: "",
		config: "ssl_enable=YES\nssl_tlsv1_3=YES\nssl_ciphersuites=X\nssl_tlsv1_2=YES\nssl_ciphers=HIGH\nssl_tlsv1_1=NO\nssl_sslv3=NO\n"},
		"ssl_tlsv1_3 YES", "ssl_ciphersuites X", "ssl_tlsv1_2 YES", "ssl_ciphers HIGH", "ssl_tlsv1_1 NO", "ssl_sslv3 NO")
}
