package certificates

// Which certificate files the services on a Linux or FreeBSD machine are
// told to use. The configuration files of a few common services are read
// for the lines that name a certificate (and its key) and, from them, the
// certificate files: so a certificate kept anywhere, such as
// /srv/tls/site.pem, is found, and is marked as used by that service.
//
// Only the configuration is read, nothing is run. The services' own rules
// are followed only as far as they matter here:
//
//   - include lines are read where they stand (a relative name is under the
//     main file's folder, and may hold wildcards);
//   - a value with a variable in it ($ssl_server_name, ${APACHE_...}) is
//     skipped, as its file cannot be known;
//   - a service that is configured is not necessarily running: the host scan
//     checks that separately (hostscan/certificates.go).
//
// A configuration line that names a key file only has the file's existence
// checked; the key is never opened. Where one file is named for both
// (HAProxy's bundles, Postfix's chain_files), it is read for its
// certificates only: private key blocks in it are not decoded, kept or
// shown.

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ServiceUse says that a service's configuration names a certificate.
type ServiceUse struct {
	Service string // "nginx", "Apache"...
	Config  string // the configuration file the line is in

	// Certificate is the file named. Key is the key file named for it, or
	// "" if there is none (the key may be in the certificate file).
	Certificate string
	Key         string
	// Chain marks a file named only for the certificates above the
	// service's own (Apache's SSLCertificateChainFile).
	Chain bool
	// Programs are the names of the service's programs, to tell whether it
	// is running; Port is the port it listens on, for a service of
	// Windows' own that has no program of its own (Remote Desktop).
	Programs []string
	Port     int
}

// serviceSpec says how one service's configuration is read.
type serviceSpec struct {
	name     string
	programs []string // process names, to tell whether it is running

	// configs are the main configuration files (wildcards allowed) and,
	// for each, the folder relative names in it are under ("" means the
	// folder the file is in).
	configs []serviceConfig

	// The words (lower case) that start a line of each kind.
	include []string // names more files to read
	cert    []string // names the service's own certificate file
	chain   []string // names a file of the certificates above it
	key     []string // names the private key file

	// several: one value may name several files (Postfix's lists).
	several bool
	// word: the file follows this word anywhere in the line (HAProxy's
	// "bind :443 ssl crt /etc/haproxy/site.pem"), and may be a folder.
	word string

	// folder: a word that sets the folder relative names are under from
	// there on (PostgreSQL's data_directory).
	folder []string
	// sections: the lines of the certificate and key words count only
	// under a "[section]" whose name starts with one of these (MariaDB's
	// [mysqld]: the same words under [client] name the client's own
	// certificate). Empty means every line counts.
	sections []string
	// macros: names written in capitals are macros defined in the file
	// ("MAIN_TLS_CERTIFICATE = CONFDIR/exim.crt") and are replaced where
	// used. A value still holding an undefined one is skipped.
	macros bool
	// ldif: lines are "name: value", as in OpenLDAP's cn=config.
	ldif bool
	// enable and defaults: a setting that switches TLS on, and the file
	// names the service then uses when no certificate is named
	// (PostgreSQL: "ssl = on" and server.crt, server.key in the data
	// folder). Without the setting set to on, nothing is used.
	enable   string
	defaults [2]string // certificate, key
	// requireEnable: certificates are used only when the enable setting is
	// on (vsftpd's ssl_enable, which is off by default even with a
	// certificate named).
	requireEnable bool
	// existing: the files (certificate, key) the service makes for itself
	// and uses when none is named, tried in order; the first whose
	// certificate is there is listed (MySQL 8's server-cert.pem in its data
	// folder: /var/lib/mysql, or /var/db/mysql on FreeBSD).
	existing [][2]string
	// joinWords: a setting is written as two words ("tls certfile = ..." in
	// Samba) and is read as one, "tls_certfile".
	joinWords bool
	// tokenLines, certTokens and keyTokens: the lines in tokenLines carry
	// "name=value" options, and those starting with a certTokens or
	// keyTokens name are the certificate and key (Squid's
	// "https_port 3129 tls-cert=/etc/squid/cert.pem tls-key=...").
	tokenLines, certTokens, keyTokens []string
	// lastWins: the service uses the LAST certificate named, not each of
	// them (PostgreSQL and MariaDB read a setting again and the later one
	// replaces the earlier: Debian's postgresql.conf names a default
	// certificate and conf.d may name another).
	lastWins bool
	// port: the port it listens on, for a service whose program name tells
	// nothing (Prosody runs as "lua").
	port int
}

type serviceConfig struct {
	glob string
	base string
}

// The services read here are the ones that name a certificate in a
// configuration file. Defaults that need no configuration (MySQL 8 making
// its own server-cert.pem in its data folder) are not followed; those files
// are found by the folder search anyway, just not marked as used.
var serviceSpecs = []serviceSpec{
	{
		name: "nginx", programs: []string{"nginx"},
		configs: []serviceConfig{{glob: "/etc/nginx/nginx.conf"}, {glob: "/usr/local/etc/nginx/nginx.conf"}},
		include: []string{"include"}, cert: []string{"ssl_certificate"}, key: []string{"ssl_certificate_key"},
	},
	{
		name: "Apache", programs: []string{"apache2", "httpd"},
		configs: []serviceConfig{
			{glob: "/etc/apache2/apache2.conf"},                      // Debian, Ubuntu
			{glob: "/etc/httpd/conf/httpd.conf", base: "/etc/httpd"}, // Red Hat family
			{glob: "/usr/local/etc/apache24/httpd.conf"},             // FreeBSD
			{glob: "/etc/apache2/httpd.conf"},                        // SUSE
		},
		include: []string{"include", "includeoptional"},
		cert:    []string{"sslcertificatefile"}, chain: []string{"sslcertificatechainfile"}, key: []string{"sslcertificatekeyfile"},
	},
	{
		name: "Postfix", programs: []string{"postfix/sbin/master", "postfix/master"}, several: true,
		configs: []serviceConfig{{glob: "/etc/postfix/main.cf"}, {glob: "/usr/local/etc/postfix/main.cf"}},
		cert: []string{"smtpd_tls_cert_file", "smtpd_tls_eccert_file", "smtpd_tls_dcert_file", "smtp_tls_cert_file",
			"smtpd_tls_chain_files", "smtp_tls_chain_files"},
		key: []string{"smtpd_tls_key_file", "smtpd_tls_eckey_file", "smtpd_tls_dkey_file", "smtp_tls_key_file"},
	},
	{
		name: "Dovecot", programs: []string{"dovecot"},
		configs: []serviceConfig{{glob: "/etc/dovecot/dovecot.conf"}, {glob: "/usr/local/etc/dovecot/dovecot.conf"}},
		include: []string{"!include", "!include_try"},
		cert:    []string{"ssl_cert", "ssl_server_cert_file"}, key: []string{"ssl_key", "ssl_server_key_file"},
	},
	{
		name: "HAProxy", programs: []string{"haproxy"}, word: "crt",
		configs: []serviceConfig{{glob: "/etc/haproxy/haproxy.cfg"}, {glob: "/usr/local/etc/haproxy.conf"}},
	},
	{
		// Settings per listener; certfile and keyfile come in pairs.
		name: "Mosquitto", programs: []string{"mosquitto"},
		configs: []serviceConfig{{glob: "/etc/mosquitto/mosquitto.conf"}, {glob: "/usr/local/etc/mosquitto/mosquitto.conf"}},
		include: []string{"include_dir"}, cert: []string{"certfile"}, key: []string{"keyfile"},
	},
	{
		// ssl_enable is off unless set, whatever certificate is named.
		name: "vsftpd", programs: []string{"vsftpd"}, enable: "ssl_enable", requireEnable: true,
		configs: []serviceConfig{{glob: "/etc/vsftpd.conf"}, {glob: "/etc/vsftpd/vsftpd.conf"}, {glob: "/usr/local/etc/vsftpd.conf"}},
		cert:    []string{"rsa_cert_file", "dsa_cert_file", "ecdsa_cert_file"}, key: []string{"rsa_private_key_file", "dsa_private_key_file", "ecdsa_private_key_file"},
	},
	{
		name: "ProFTPD", programs: []string{"proftpd"},
		configs: []serviceConfig{{glob: "/etc/proftpd/proftpd.conf"}, {glob: "/etc/proftpd.conf"}, {glob: "/usr/local/etc/proftpd.conf"}},
		include: []string{"include"},
		cert:    []string{"tlsrsacertificatefile", "tlseccertificatefile", "tlsdsacertificatefile"},
		chain:   []string{"tlscertificatechainfile"},
		key:     []string{"tlsrsacertificatekeyfile", "tlseccertificatekeyfile", "tlsdsacertificatekeyfile"},
	},
	{
		// "tls certfile = ..." in smb.conf. Samba makes its own certificate
		// when it acts as a domain controller, in its private folder.
		name: "Samba", programs: []string{"smbd", "samba"}, joinWords: true,
		configs: []serviceConfig{{glob: "/etc/samba/smb.conf"}, {glob: "/usr/local/etc/smb4.conf"}, {glob: "/usr/local/etc/samba4/smb.conf"}},
		include: []string{"include"},
		cert:    []string{"tls_certfile"}, key: []string{"tls_keyfile"},
		existing: [][2]string{{"/var/lib/samba/private/tls/cert.pem", "/var/lib/samba/private/tls/key.pem"}},
	},
	{
		// The certificate is an option of the port line.
		name: "Squid", programs: []string{"squid", "squid-openssl", "squid-gnutls"},
		configs:    []serviceConfig{{glob: "/etc/squid/squid.conf"}, {glob: "/usr/local/etc/squid/squid.conf"}, {glob: "/etc/squid3/squid.conf"}},
		include:    []string{"include"},
		tokenLines: []string{"https_port", "http_port"}, certTokens: []string{"tls-cert=", "cert="}, keyTokens: []string{"tls-key=", "key="},
	},
	{
		// The TURN server of Jitsi Meet and of many other WebRTC and VoIP
		// setups: "cert=" and "pkey=", used for TLS and DTLS unless "no-tls"
		// and "no-dtls" are both there (which is not checked: a named
		// certificate is almost always meant to be used).
		name: "coturn", programs: []string{"turnserver"},
		configs: []serviceConfig{{glob: "/etc/turnserver.conf"}, {glob: "/etc/coturn/turnserver.conf"},
			{glob: "/usr/local/etc/turnserver.conf"}, {glob: "/usr/local/etc/coturn/turnserver.conf"}},
		cert: []string{"cert"}, key: []string{"pkey"},
	},
	{
		name: "OpenVPN", programs: []string{"openvpn"},
		configs: []serviceConfig{{glob: "/etc/openvpn/*.conf"}, {glob: "/etc/openvpn/server/*.conf"}, {glob: "/usr/local/etc/openvpn/*.conf"}},
		cert:    []string{"cert"}, key: []string{"key"},
	},
	{
		// Relative names are under the data folder, which Debian keeps apart
		// from the configuration (data_directory).
		name: "PostgreSQL", programs: []string{"postgres", "postmaster"}, folder: []string{"data_directory"}, lastWins: true,
		enable: "ssl", defaults: [2]string{"server.crt", "server.key"},
		configs: []serviceConfig{
			{glob: "/etc/postgresql/*/*/postgresql.conf"},    // Debian, Ubuntu
			{glob: "/var/lib/pgsql/data/postgresql.conf"},    // Red Hat family
			{glob: "/var/lib/pgsql/*/data/postgresql.conf"},  // Red Hat family, PGDG packages
			{glob: "/var/db/postgres/data*/postgresql.conf"}, // FreeBSD
			{glob: "/usr/local/pgsql/data/postgresql.conf"},  // built from source
		},
		include: []string{"include", "include_if_exists", "include_dir"},
		cert:    []string{"ssl_cert_file"}, key: []string{"ssl_key_file"},
	},
	{
		name: "MariaDB/MySQL", programs: []string{"mariadbd", "mysqld"}, lastWins: true, sections: []string{"mysqld", "server", "mariadb"},
		configs: []serviceConfig{
			{glob: "/etc/mysql/my.cnf"}, {glob: "/etc/my.cnf"}, {glob: "/usr/local/etc/mysql/my.cnf"},
			{glob: "/usr/local/etc/my.cnf"},
		},
		include: []string{"!include", "!includedir"},
		cert:    []string{"ssl_cert", "ssl-cert"}, key: []string{"ssl_key", "ssl-key"},
		// MySQL 8 makes these in its data folder when none is named
		// (MariaDB does not, so the files are not there).
		existing: [][2]string{
			{"/var/lib/mysql/server-cert.pem", "/var/lib/mysql/server-key.pem"},
			{"/var/db/mysql/server-cert.pem", "/var/db/mysql/server-key.pem"},
		},
	},
	{
		// Debian's own configuration is generated from conf.d, and
		// config.autogenerated is what runs.
		name: "Exim", programs: []string{"exim4", "exim"}, macros: true,
		configs: []serviceConfig{
			{glob: "/var/lib/exim4/config.autogenerated"}, {glob: "/etc/exim4/exim4.conf"},
			{glob: "/etc/exim/exim.conf"}, {glob: "/usr/local/etc/exim/configure"},
		},
		cert: []string{"tls_certificate"}, key: []string{"tls_privatekey"},
	},
	{
		name: "OpenLDAP (slapd)", programs: []string{"slapd"}, ldif: true,
		configs: []serviceConfig{
			{glob: "/etc/ldap/slapd.d/cn=config.ldif"}, {glob: "/etc/openldap/slapd.d/cn=config.ldif"},
		},
		cert: []string{"olctlscertificatefile"}, chain: []string{"olctlscacertificatefile"}, key: []string{"olctlscertificatekeyfile"},
	},
	{
		name: "OpenLDAP (slapd)", programs: []string{"slapd"},
		configs: []serviceConfig{
			{glob: "/etc/ldap/slapd.conf"}, {glob: "/etc/openldap/slapd.conf"}, {glob: "/usr/local/etc/openldap/slapd.conf"},
		},
		include: []string{"include"},
		cert:    []string{"tlscertificatefile"}, chain: []string{"tlscacertificatefile"}, key: []string{"tlscertificatekeyfile"},
	},
	{
		// A Lua file; the certificate and key are named in an "ssl = {...}"
		// table, globally or for a host. Prosody runs as "lua", so its port
		// tells whether it is running.
		name: "Prosody", port: 5222,
		configs: []serviceConfig{{glob: "/etc/prosody/prosody.cfg.lua"}, {glob: "/usr/local/etc/prosody/prosody.cfg.lua"}},
		include: []string{"include"},
		cert:    []string{"certificate"}, key: []string{"key"},
	},
}

// maxIncludeDepth stops files that include each other.
const maxIncludeDepth = 8

// maxServiceFiles is the most configuration files read for one service.
const maxServiceFiles = 500

// ReadServices reads the services' configuration under root and lists the
// certificate files they name.
func ReadServices(root string) []ServiceUse {
	uses := []ServiceUse{}
	for _, spec := range serviceSpecs {
		for _, config := range spec.configs {
			for _, path := range globIn(root, config.glob) {
				base := config.base
				if base == "" {
					base = filepath.ToSlash(filepath.Dir(path))
				}
				reader := &serviceReader{root: root, spec: spec, base: base, seen: map[string]bool{}, main: path}
				reader.read(path, 0)
				uses = append(uses, reader.result()...)
			}
		}
	}
	uses = append(uses, readCockpit(root)...)
	uses = addMadeFiles(root, uses)
	return addProsodyFolder(root, uses)
}

// addMadeFiles adds the files a service makes for itself (serviceSpec.existing)
// when it has no configuration file at all, so nothing above listed it: on
// FreeBSD, MySQL has only a sample my.cnf and still makes server-cert.pem.
func addMadeFiles(root string, uses []ServiceUse) []ServiceUse {
	for _, spec := range serviceSpecs {
		listed := false
		for _, use := range uses {
			listed = listed || use.Service == spec.name
		}
		if listed {
			continue
		}
		for _, pair := range spec.existing {
			if _, err := statIn(root, pair[0]); err == nil {
				uses = append(uses, ServiceUse{Service: spec.name, Config: filepath.ToSlash(filepath.Dir(pair[0])),
					Programs: spec.programs, Port: spec.port, Certificate: pair[0], Key: pair[1]})
				break
			}
		}
	}
	return uses
}

// prosodyFolders are where Prosody looks for a certificate of each host when
// the configuration names none: "<host>.crt" with "<host>.key", or
// "<host>/fullchain.pem" with "<host>/privkey.pem" (Let's Encrypt's layout).
var prosodyFolders = []string{"/etc/prosody/certs", "/usr/local/etc/prosody/certs"}

// addProsodyFolder adds the certificates of Prosody's certs folder, when the
// configuration is there and does not already name them.
func addProsodyFolder(root string, uses []ServiceUse) []ServiceUse {
	named := map[string]bool{}
	for _, use := range uses {
		named[use.Certificate] = true
	}
	for _, folder := range prosodyFolders {
		config := filepath.Dir(folder) + "/prosody.cfg.lua"
		if _, err := statIn(root, config); err != nil {
			continue
		}
		add := func(cert, key string) {
			if named[cert] {
				return
			}
			if _, err := statIn(root, key); err != nil {
				key = ""
			}
			named[cert] = true
			uses = append(uses, ServiceUse{Service: "Prosody", Config: folder, Certificate: cert, Key: key, Port: 5222})
		}
		for _, cert := range globIn(root, folder+"/*.crt") {
			add(cert, strings.TrimSuffix(cert, ".crt")+".key")
		}
		for _, cert := range globIn(root, folder+"/*/fullchain.pem") {
			add(cert, filepath.ToSlash(filepath.Dir(cert))+"/privkey.pem")
		}
	}
	return uses
}

// cockpitFolders are where Cockpit's web service looks for its certificate.
// It uses the last file of the folder, in name order, that ends in ".cert"
// (the key is the ".key" file beside it, or in the same file); with none it
// makes a self-signed one of its own in /run, which is not kept.
var cockpitFolders = []string{"/etc/cockpit/ws-certs.d"}

// readCockpit says which certificate Cockpit uses.
func readCockpit(root string) []ServiceUse {
	uses := []ServiceUse{}
	for _, folder := range cockpitFolders {
		matches := globIn(root, folder+"/*.cert")
		if len(matches) == 0 {
			continue
		}
		sort.Strings(matches) // Glob already does; said here because it matters
		last := matches[len(matches)-1]
		key := strings.TrimSuffix(last, ".cert") + ".key"
		if _, err := statIn(root, key); err != nil {
			key = ""
		}
		uses = append(uses, ServiceUse{Service: "Cockpit", Config: folder, Certificate: last, Key: key,
			Programs: []string{"cockpit-ws"}})
	}
	return uses
}

// serviceReader reads one service's files.
type serviceReader struct {
	root string
	spec serviceSpec
	base string
	seen map[string]bool
	uses []ServiceUse

	// certBase is the folder certificate and key names are under, when it
	// is not the configuration's own (see serviceSpec.folder).
	certBase string
	// macros are the macros defined so far (macro services only).
	macros map[string]string
	// main is the configuration file the reader started from.
	main string
	// enabled is the last value of the enable setting, and enabledIn its file.
	enabled   bool
	enabledIn string
}

// result gives what the reader found. For a service that uses the last
// certificate named, that is one; its key is the last one named too, which
// may be in another file.
func (r *serviceReader) result() []ServiceUse {
	if r.spec.requireEnable && !r.enabled {
		return nil
	}
	if len(r.uses) == 0 {
		for _, pair := range r.spec.existing {
			if _, err := statIn(r.root, pair[0]); err == nil {
				return []ServiceUse{{Service: r.spec.name, Config: r.main, Programs: r.spec.programs, Port: r.spec.port,
					Certificate: pair[0], Key: pair[1]}}
			}
		}
	}
	if len(r.uses) == 0 && r.enabled && r.spec.defaults[0] != "" {
		// TLS is on and no certificate is named: the default files.
		folder := r.certBase
		if folder == "" {
			folder = r.base
		}
		return []ServiceUse{{Service: r.spec.name, Config: r.enabledIn, Programs: r.spec.programs, Port: r.spec.port,
			Certificate: filepath.ToSlash(filepath.Join(folder, r.spec.defaults[0])),
			Key:         filepath.ToSlash(filepath.Join(folder, r.spec.defaults[1]))}}
	}
	if !r.spec.lastWins || len(r.uses) < 2 {
		return r.uses
	}
	last := r.uses[len(r.uses)-1]
	for i := len(r.uses) - 1; i >= 0 && last.Key == ""; i-- {
		last.Key = r.uses[i].Key
	}
	return []ServiceUse{last}
}

// read reads one configuration file, and the files it includes.
func (r *serviceReader) read(path string, depth int) {
	if depth > maxIncludeDepth || r.seen[path] || len(r.seen) >= maxServiceFiles {
		return
	}
	r.seen[path] = true
	data, err := readSmallFile(locate(r.root, path))
	if err != nil || data == nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	if r.spec.macros {
		r.readMacros(lines)
	}
	// A key line comes before or after the certificate line, so the lines
	// of one file are collected first and paired afterwards.
	var certs []ServiceUse
	var keys []string
	section := ""
	// For a service where the last setting wins, the files included are
	// read after this file's own settings, since they are collected after
	// them: they sit at the end of the file in practice (Debian's
	// postgresql.conf and my.cnf both end that way).
	var later []string
	for _, line := range lines {
		if r.spec.ldif {
			line = strings.Replace(line, ": ", " ", 1)
		}
		if r.spec.joinWords {
			line = joinFirstWords(line)
		}
		word, values := configLine(line, r.spec.several)
		if word == "" {
			continue
		}
		if strings.HasPrefix(word, "[") && len(r.spec.sections) > 0 {
			section = strings.Trim(word, "[]")
			continue
		}
		if len(r.spec.sections) > 0 && !inSections(section, r.spec.sections) && !contains(r.spec.include, word) {
			continue
		}
		if r.spec.macros {
			values = r.replaceMacros(values)
			if len(values) == 0 && contains(append(r.spec.cert, r.spec.key...), word) {
				continue // names a macro that is not defined
			}
		}
		if r.spec.enable != "" && word == r.spec.enable && len(values) > 0 {
			switch strings.ToLower(values[0]) {
			case "on", "true", "yes", "1":
				r.enabled, r.enabledIn = true, path
			default:
				r.enabled = false
			}
		}
		switch {
		case contains(r.spec.folder, word):
			if len(values) > 0 && strings.HasPrefix(values[0], "/") {
				r.certBase = filepath.ToSlash(filepath.Clean(values[0]))
			}
		case contains(r.spec.include, word):
			for _, value := range values {
				for _, match := range r.expand(value, path) {
					if r.spec.lastWins {
						later = append(later, match)
					} else {
						r.read(match, depth+1)
					}
				}
			}
		case contains(r.spec.cert, word):
			for _, value := range values {
				certs = append(certs, ServiceUse{Service: r.spec.name, Config: path, Certificate: r.certName(value, path), Programs: r.spec.programs, Port: r.spec.port})
			}
		case contains(r.spec.chain, word):
			for _, value := range values {
				certs = append(certs, ServiceUse{Service: r.spec.name, Config: path, Certificate: r.certName(value, path), Chain: true, Programs: r.spec.programs, Port: r.spec.port})
			}
		case contains(r.spec.key, word):
			for _, value := range values {
				keys = append(keys, r.certName(value, path))
			}
		}
		if contains(r.spec.tokenLines, word) {
			for _, value := range values {
				switch {
				case hasTokenPrefix(value, r.spec.certTokens):
					certs = append(certs, ServiceUse{Service: r.spec.name, Config: path, Certificate: r.certName(afterEquals(value), path), Programs: r.spec.programs, Port: r.spec.port})
				case hasTokenPrefix(value, r.spec.keyTokens):
					keys = append(keys, r.certName(afterEquals(value), path))
				}
			}
		}
		if r.spec.word != "" {
			for i, token := range append([]string{word}, values...) {
				if token == r.spec.word && i+1 <= len(values) {
					for _, file := range r.expand(values[i], path) {
						certs = append(certs, ServiceUse{Service: r.spec.name, Config: path, Certificate: file, Programs: r.spec.programs})
					}
				}
			}
		}
	}
	// The key lines are matched to the certificate lines in order, when
	// there are as many (nginx and Apache put each pair in a server block;
	// a chain file has no key of its own).
	plain := []int{}
	for i, c := range certs {
		if !c.Chain {
			plain = append(plain, i)
		}
	}
	if len(keys) == len(plain) {
		for n, i := range plain {
			certs[i].Key = keys[n]
		}
	}
	for _, c := range certs {
		if c.Certificate != "" { // "" is a name with a variable in it
			r.uses = append(r.uses, c)
		}
	}
	for _, match := range later {
		r.read(match, depth+1)
	}
}

// joinFirstWords turns "tls certfile = /x" into "tls_certfile = /x": the
// first two words of a setting written as two (Samba's) become one.
func joinFirstWords(line string) string {
	fields := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(fields) < 3 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") ||
		strings.Contains(fields[0], "=") || strings.HasPrefix(fields[1], "=") {
		return line
	}
	return fields[0] + "_" + fields[1] + " " + fields[2]
}

// hasTokenPrefix says whether an option such as "tls-cert=/etc/x.pem" starts
// with one of the names, lower case ("tls-cert=").
func hasTokenPrefix(token string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(strings.ToLower(token), prefix) {
			return true
		}
	}
	return false
}

// afterEquals gives what follows the first "=" of an option.
func afterEquals(token string) string {
	_, value, _ := strings.Cut(token, "=")
	return strings.Trim(value, `"'`)
}

// certName is absolute for a name of a certificate or key: under the
// folder the service names for them, if it names one.
func (r *serviceReader) certName(name, config string) string {
	if r.certBase != "" && !strings.HasPrefix(name, "/") && !strings.Contains(name, "$") {
		return filepath.ToSlash(filepath.Join(r.certBase, name))
	}
	return r.absolute(name, config)
}

// inSections says whether a section name starts with one of the names
// ("mariadb-10.6" is a MariaDB section).
func inSections(section string, names []string) bool {
	for _, name := range names {
		if strings.HasPrefix(section, name) {
			return true
		}
	}
	return false
}

// macroName is how a macro is written: capitals, digits and underscores.
var macroName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// readMacros notes the macros a file defines ("CONFDIR = /etc/exim4"; the
// line's first word has been put in lower case, so only the shape is
// checked here and the name is kept in capitals).
func (r *serviceReader) readMacros(lines []string) {
	if r.macros == nil {
		r.macros = map[string]string{}
	}
	for _, line := range lines {
		name, _, found := strings.Cut(strings.TrimSpace(line), "=")
		name = strings.TrimSpace(name)
		if found && macroName.MatchString(name) {
			_, values := configLine(line, false)
			// The first definition counts: Debian's later ones are
			// inside ".ifndef", which the user's own value defeats.
			if _, defined := r.macros[name]; len(values) > 0 && !defined {
				r.macros[name] = values[0]
			}
		}
	}
}

// replaceMacros puts each macro's value where its name is used, and drops
// a value that still holds the name of a macro that is not defined.
func (r *serviceReader) replaceMacros(values []string) []string {
	kept := []string{}
	for _, value := range values {
		for round := 0; round < 4; round++ { // a macro may use another
			for _, name := range r.macroNames() {
				value = strings.ReplaceAll(value, name, r.macros[name])
			}
		}
		if !macroUse.MatchString(value) {
			kept = append(kept, value)
		}
	}
	return kept
}

// macroNames lists the macros longest first, so that one that starts with
// another's name (MAIN_TLS_CERTIFICATE, MAIN_TLS) is replaced whole.
func (r *serviceReader) macroNames() []string {
	names := make([]string, 0, len(r.macros))
	for name := range r.macros {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	return names
}

// macroUse finds a macro name left in a value: a word of capitals, at least
// four letters, at the start of the value or after a slash is not one.
var macroUse = regexp.MustCompile(`(^|[^A-Za-z0-9_.-])[A-Z][A-Z0-9_]{3,}($|[^A-Za-z0-9_.-])`)

// absolute makes a file name found in a configuration into a path: names
// without a folder are under the service's own folder. Values with a
// variable in them give "" and are skipped by the caller.
func (r *serviceReader) absolute(name, config string) string {
	if strings.ContainsAny(name, "$") {
		return ""
	}
	if strings.HasPrefix(name, "/") {
		return filepath.ToSlash(filepath.Clean(name))
	}
	return filepath.ToSlash(filepath.Join(r.base, name))
}

// expand turns an include value or a file value into the files it names:
// wildcards are expanded and a folder is read as every file in it.
func (r *serviceReader) expand(value, config string) []string {
	name := r.absolute(value, config)
	if name == "" {
		return nil
	}
	matches := globIn(r.root, name)
	files := []string{}
	for _, match := range matches {
		info, err := statIn(r.root, match)
		if err != nil {
			continue
		}
		if info.IsDir() {
			entries, _ := readDirIn(r.root, match)
			for _, entry := range entries {
				if !entry.IsDir() {
					files = append(files, match+"/"+entry.Name())
				}
			}
			continue
		}
		files = append(files, match)
	}
	if len(matches) == 0 {
		files = append(files, name) // not there: still named, so it is reported as missing
	}
	return files
}

// configLine splits a line of a configuration file into its first word
// (lower case) and the values after it. Comments, a trailing ";", quotes,
// "=" between the two and the "<" Dovecot puts before a file name are
// removed. several: a value may be a list separated by commas or spaces.
func configLine(line string, several bool) (word string, values []string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	if comment := strings.Index(line, " #"); comment >= 0 {
		line = line[:comment]
	}
	line = strings.TrimSuffix(strings.TrimSpace(line), ";")
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), nil
	}
	word = strings.ToLower(line[:end])
	rest := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line[end:]), "="))
	rest = strings.TrimPrefix(rest, "<")
	separators := " \t"
	if several {
		separators = " \t,"
	}
	for _, value := range strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune(separators, r) }) {
		values = append(values, strings.Trim(value, `"',`))
	}
	return word, values
}

func contains(list []string, word string) bool {
	for _, item := range list {
		if item == word {
			return true
		}
	}
	return false
}
