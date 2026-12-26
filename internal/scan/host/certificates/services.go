package certificates

// Which certificate files the services on a Linux or FreeBSD machine are
// told to use. The configuration files of a few common services are read
// for the lines that name a certificate (and its key) and, from them, the
// certificate files: so a certificate kept anywhere, such as
// /srv/tls/site.pem, is found, and is marked as used by that service.
//
// Only the configuration is read, nothing is run. Package serviceconf says
// where each service's configuration is and reads its lines; this file says
// which of those lines name a certificate. Two rules matter here:
//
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
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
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
	// Host is the host name a Windows SNI binding answers to, "" for a
	// service that answers to any.
	Host string
}

// serviceSpec says which lines of one service's configuration name its
// certificates and keys.
type serviceSpec struct {
	layout serviceconf.Layout
	// lines gives the settings, for a service whose files do not all consist of lines; nil:
	// the layout is enough.
	lines func(root string) []serviceconf.PlacedLine

	// The words (lower case) that start a line of each kind.
	cert  []string // names the service's own certificate file
	chain []string // names a file of the certificates above it
	key   []string // names the private key file

	// word: the file follows this word anywhere in the line (HAProxy's
	// "bind :443 ssl crt /etc/haproxy/site.pem"), and may be a folder.
	word string
	// listWord: the word before a file that lists certificates, one on each
	// line (HAProxy's "crt-list /etc/haproxy/crt.list").
	listWord string

	// folder: a word that sets the folder relative names are under from
	// there on (PostgreSQL's data_directory, HAProxy's crt-base).
	folder []string
	// enable and defaults: a setting that switches TLS on, and the file
	// names the service then uses when no certificate is named
	// (PostgreSQL: "ssl = on" and server.crt, server.key in the data
	// folder). Without the setting set to on, nothing is used.
	enable   string
	defaults [2]string // certificate, key
	// requireEnable: certificates are used only when the enable setting is
	// on (vsftpd's ssl_enable, which is off by default even with a
	// certificate named, and PostgreSQL's ssl).
	requireEnable bool
	// overrides: a file in the folder of the certificates that is read last
	// (what PostgreSQL's ALTER SYSTEM writes).
	overrides string
	// existing: the files (certificate, key) the service makes for itself
	// and uses when none is named, tried in order; the first whose
	// certificate is there is listed (MySQL 8's server-cert.pem in its data
	// folder: /var/lib/mysql, or /var/db/mysql on FreeBSD).
	existing [][2]string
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
	// saved: the setting that names the certificate where MySQL saves the settings made
	// with SQL (see mysqlsaved.go).
	saved string
}

// The services read here are the ones that name a certificate in a
// configuration file. Defaults that need no configuration (MySQL 8 making
// its own server-cert.pem in its data folder) are not followed; those files
// are found by the folder search anyway, just not marked as used.
var serviceSpecs = []serviceSpec{
	{
		layout: serviceconf.Nginx,
		cert:   []string{"ssl_certificate"}, key: []string{"ssl_certificate_key"},
	},
	{
		layout: serviceconf.Apache,
		cert:   []string{"sslcertificatefile"}, chain: []string{"sslcertificatechainfile"}, key: []string{"sslcertificatekeyfile"},
	},
	{
		layout: serviceconf.Postfix,
		cert: []string{"smtpd_tls_cert_file", "smtpd_tls_eccert_file", "smtpd_tls_dcert_file", "smtp_tls_cert_file",
			"lmtp_tls_cert_file", "tlsproxy_tls_cert_file", "smtpd_tls_chain_files", "smtp_tls_chain_files", "lmtp_tls_chain_files", "tlsproxy_tls_chain_files"},
		key: []string{"smtpd_tls_key_file", "smtpd_tls_eckey_file", "smtpd_tls_dkey_file", "smtp_tls_key_file", "lmtp_tls_key_file", "tlsproxy_tls_key_file"},
	},
	{
		layout: serviceconf.Dovecot,
		cert:   []string{"ssl_cert", "ssl_server_cert_file"}, key: []string{"ssl_key", "ssl_server_key_file"},
	},
	{layout: serviceconf.HAProxy, word: "crt", listWord: "crt-list", folder: []string{"crt-base"}},
	{
		// Settings per listener; certfile and keyfile come in pairs.
		layout: serviceconf.Mosquitto,
		cert:   []string{"certfile"}, key: []string{"keyfile"},
	},
	{
		// ssl_enable is off unless set, whatever certificate is named.
		layout: serviceconf.Vsftpd, enable: "ssl_enable", requireEnable: true,
		cert: []string{"rsa_cert_file", "dsa_cert_file", "ecdsa_cert_file"}, key: []string{"rsa_private_key_file", "dsa_private_key_file", "ecdsa_private_key_file"},
	},
	{
		layout: serviceconf.ProFTPD,
		cert:   []string{"tlsrsacertificatefile", "tlseccertificatefile", "tlsdsacertificatefile"},
		chain:  []string{"tlscertificatechainfile"},
		key:    []string{"tlsrsacertificatekeyfile", "tlseccertificatekeyfile", "tlsdsacertificatekeyfile"},
	},
	{
		// "tls certfile = ..." in smb.conf. Samba makes its own certificate
		// when it acts as a domain controller, in its private folder.
		layout: serviceconf.Samba,
		cert:   []string{"tls_certfile"}, key: []string{"tls_keyfile"},
		existing: [][2]string{{"/var/lib/samba/private/tls/cert.pem", "/var/lib/samba/private/tls/key.pem"}},
	},
	{
		// The certificate is an option of the port line.
		layout:     serviceconf.Squid,
		tokenLines: []string{"https_port", "http_port"}, certTokens: []string{"tls-cert=", "cert="}, keyTokens: []string{"tls-key=", "key="},
	},
	{
		// "cert=" and "pkey=", used for TLS and DTLS unless "no-tls" and
		// "no-dtls" are both there (which is not checked: a named
		// certificate is almost always meant to be used).
		layout: serviceconf.Coturn,
		cert:   []string{"cert"}, key: []string{"pkey"},
	},
	{
		layout: serviceconf.OpenVPN,
		cert:   []string{"cert"}, key: []string{"key"},
	},
	{
		// "cert" and "key", for all its services or for one; the key may
		// be in the certificate's file.
		layout: serviceconf.Stunnel,
		cert:   []string{"cert"}, key: []string{"key"},
	},
	{
		// The key is often in the certificate's file ("pemfile").
		layout: serviceconf.Lighttpd,
		cert:   []string{"ssl.pemfile"}, key: []string{"ssl.privkey"},
	},
	redisSpec(serviceconf.Redis),
	redisSpec(serviceconf.Valkey),
	{
		// Relative names are under the data folder, which Debian keeps apart
		// from the configuration (data_directory).
		layout: serviceconf.PostgreSQL, folder: []string{"data_directory"}, lastWins: true,
		enable: "ssl", requireEnable: true, overrides: "postgresql.auto.conf", defaults: [2]string{"server.crt", "server.key"},
		cert: []string{"ssl_cert_file"}, key: []string{"ssl_key_file"},
	},
	{
		layout: serviceconf.MariaDB, lastWins: true, saved: "ssl_cert",
		cert: []string{"ssl_cert", "ssl-cert"}, key: []string{"ssl_key", "ssl-key"},
		// MySQL 8 makes these in its data folder when none is named
		// (MariaDB does not, so the files are not there).
		existing: [][2]string{
			{"/var/lib/mysql/server-cert.pem", "/var/lib/mysql/server-key.pem"},
			{"/var/db/mysql/server-cert.pem", "/var/db/mysql/server-key.pem"},
		},
	},
	// MySQL's ports for administration and for its X Protocol can each have one of
	// their own. An entry for each, as only the last of a name counts.
	{layout: serviceconf.MariaDB, lastWins: true, saved: "admin_ssl_cert", cert: mysqlWords("admin_ssl_cert"), key: mysqlWords("admin_ssl_key")},
	{layout: serviceconf.MariaDB, lastWins: true, saved: "mysqlx_ssl_cert", cert: mysqlWords("mysqlx_ssl_cert"), key: mysqlWords("mysqlx_ssl_key")},
	{
		layout: serviceconf.Exim,
		cert:   []string{"tls_certificate"}, key: []string{"tls_privatekey"},
	},
	{
		layout: serviceconf.SlapdDatabase,
		cert:   []string{"olctlscertificatefile"}, chain: []string{"olctlscacertificatefile"}, key: []string{"olctlscertificatekeyfile"},
	},
	{
		layout: serviceconf.SlapdFile,
		cert:   []string{"tlscertificatefile"}, chain: []string{"tlscacertificatefile"}, key: []string{"tlscertificatekeyfile"},
	},
	{
		// For its messages, its two kinds of pages and its two WebSocket ports.
		layout: serviceconf.RabbitMQ, lines: serviceconf.RabbitMQLines,
		cert: []string{"ssl_options.certfile", "management.ssl.certfile", "prometheus.ssl.certfile", "web_mqtt.ssl.certfile", "web_stomp.ssl.certfile"},
		key:  []string{"ssl_options.keyfile", "management.ssl.keyfile", "prometheus.ssl.keyfile", "web_mqtt.ssl.keyfile", "web_stomp.ssl.keyfile"},
	},
	{
		// The certificate and key are named in an "ssl = {...}" table,
		// globally or for a host.
		layout: serviceconf.Prosody,
		cert:   []string{"certificate"}, key: []string{"key"},
	},
}

// mysqlWords gives the usual spellings of one of MySQL's options.
func mysqlWords(name string) []string {
	dashes := strings.ReplaceAll(name, "_", "-")
	return []string{name, dashes, "loose_" + name, "loose-" + dashes}
}

// redisSpec is the lines of Redis, and of Valkey, the open fork of it. The
// client's certificate is the one it shows to other servers of its kind.
// Relative names are under "dir", the folder it works in.
func redisSpec(layout serviceconf.Layout) serviceSpec {
	return serviceSpec{
		layout: layout, folder: []string{"dir"},
		cert: []string{"tls-cert-file", "tls-alt-cert-file", "tls-client-cert-file"},
		key:  []string{"tls-key-file", "tls-alt-key-file", "tls-client-key-file"},
	}
}

// ReadServices reads the services' configuration under root and lists the
// certificate files they name.
func ReadServices(root string) []ServiceUse {
	uses := []ServiceUse{}
	for _, spec := range serviceSpecs {
		uses = append(uses, spec.read(root)...)
	}
	uses = append(uses, readCockpit(root)...)
	uses = append(uses, readOwnForms(root)...)
	uses = addMadeFiles(root, uses)
	return addProsodyFolder(root, uses)
}

// readNamed lists the certificate files that are named in the settings files which running
// services were told of when they were started.
func readNamed(root string, named serviceconf.Named) []ServiceUse {
	uses := []ServiceUse{}
	for _, spec := range serviceSpecs {
		for _, layout := range named.Layouts(root, spec.layout) {
			spec.layout = layout
			uses = append(uses, spec.read(root)...)
		}
	}
	for _, layout := range named.Layouts(root, serviceconf.Caddy) {
		uses = append(uses, usesOf(layout, serviceconf.CaddyCertificates(root, layout))...)
	}
	for _, layout := range named.Layouts(root, serviceconf.Envoy) {
		uses = append(uses, usesOf(layout, serviceconf.EnvoyCertificates(root, layout))...)
	}
	for _, start := range named.Traefiks() {
		uses = append(uses, usesOf(serviceconf.Traefik, start.Read(root).Certificates())...)
	}
	return uses
}

// read lists the certificate files that one service's configuration names.
func (spec serviceSpec) read(root string) []ServiceUse {
	if spec.lines != nil {
		return fromLines(root, spec)
	}
	named := []ServiceUse{}
	for _, config := range spec.layout.Open(root) {
		reader := &serviceReader{root: root, spec: spec, config: config}
		if spec.lastWins {
			// Line by line, as which is last goes across the files.
			lines := config.InOrder()
			reader.readLines(lines)
			if spec.overrides != "" {
				reader.readLines(spec.layout.File(root, reader.folder()+"/"+spec.overrides).InOrder())
			}
		} else {
			config.Read(reader.readFile)
		}
		named = append(named, reader.result()...)
	}
	if spec.saved != "" {
		named = withSavedMySQL(root, spec, named)
	}
	return named
}

// fromLines reads the certificates of a service whose spec gives its lines. The lines of one
// file are read together, so that a certificate finds its key.
func fromLines(root string, spec serviceSpec) []ServiceUse {
	files, lines := []string{}, map[string][]serviceconf.Line{}
	for _, line := range spec.lines(root) {
		if _, known := lines[line.Path]; !known {
			files = append(files, line.Path)
		}
		lines[line.Path] = append(lines[line.Path], line.Line)
	}
	found := []ServiceUse{}
	for _, file := range files {
		reader := &serviceReader{root: root, spec: spec, config: &serviceconf.Config{Main: file, Base: filepath.ToSlash(filepath.Dir(file))}}
		reader.readFile(file, lines[file])
		found = append(found, reader.result()...)
	}
	return found
}

// addMadeFiles adds the files a service makes for itself (serviceSpec.existing)
// when it has no configuration file at all, so nothing above listed it: on
// FreeBSD, MySQL has only a sample my.cnf and still makes server-cert.pem.
func addMadeFiles(root string, uses []ServiceUse) []ServiceUse {
	for _, spec := range serviceSpecs {
		listed := false
		for _, use := range uses {
			listed = listed || use.Service == spec.layout.Name
		}
		if listed {
			continue
		}
		for _, pair := range spec.existing {
			if _, err := rootfs.Stat(root, pair[0]); err == nil {
				uses = append(uses, ServiceUse{Service: spec.layout.Name, Config: filepath.ToSlash(filepath.Dir(pair[0])),
					Programs: spec.layout.Programs, Port: spec.layout.Port, Certificate: pair[0], Key: pair[1]})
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
		if _, err := rootfs.Stat(root, config); err != nil {
			continue
		}
		add := func(cert, key string) {
			if named[cert] {
				return
			}
			if _, err := rootfs.Stat(root, key); err != nil {
				key = ""
			}
			named[cert] = true
			uses = append(uses, ServiceUse{Service: "Prosody", Config: folder, Certificate: cert, Key: key, Port: 5222})
		}
		for _, cert := range rootfs.Glob(root, folder+"/*.crt") {
			add(cert, strings.TrimSuffix(cert, ".crt")+".key")
		}
		for _, cert := range rootfs.Glob(root, folder+"/*/fullchain.pem") {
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
		matches := rootfs.Glob(root, folder+"/*.cert")
		if len(matches) == 0 {
			continue
		}
		sort.Strings(matches) // Glob already does; said here because it matters
		last := matches[len(matches)-1]
		key := strings.TrimSuffix(last, ".cert") + ".key"
		if _, err := rootfs.Stat(root, key); err != nil {
			key = ""
		}
		uses = append(uses, ServiceUse{Service: "Cockpit", Config: folder, Certificate: last, Key: key,
			Programs: []string{"cockpit-ws"}})
	}
	return uses
}

// readOwnForms says which certificates Caddy, Traefik, Envoy, MongoDB and ejabberd use, and
// Postfix for one port; and those that the machine or its users log in with
// (serviceconf/identities.go). Their files are not lines that name one (see serviceconf/proxycerts.go,
// mongodb.go, ejabberd.go and postfixmaster.go).
func readOwnForms(root string) []ServiceUse {
	uses := []ServiceUse{}
	add := func(layout serviceconf.Layout, named []serviceconf.NamedCertificate) {
		uses = append(uses, usesOf(layout, named)...)
	}
	add(serviceconf.Caddy, serviceconf.CaddyCertificates(root, serviceconf.Caddy))
	add(serviceconf.Traefik, serviceconf.TraefikCertificates(root))
	add(serviceconf.Envoy, serviceconf.EnvoyCertificates(root, serviceconf.Envoy))
	add(serviceconf.MongoDB, serviceconf.MongoDBCertificates(root))
	add(serviceconf.Ejabberd, serviceconf.EjabberdCertificates(root))
	add(serviceconf.Postfix, serviceconf.PostfixCertificates(root))
	add(serviceconf.NetworkManager, serviceconf.NetworkManagerCertificates(root))
	add(serviceconf.WPASupplicant, serviceconf.WPASupplicantCertificates(root))
	add(serviceconf.KerberosServer, serviceconf.KerberosServerCertificates(root))
	add(serviceconf.KerberosClient, serviceconf.KerberosClientCertificates(root))
	return uses
}

// usesOf says that a service uses these certificates.
func usesOf(layout serviceconf.Layout, named []serviceconf.NamedCertificate) []ServiceUse {
	uses := []ServiceUse{}
	for _, n := range named {
		uses = append(uses, ServiceUse{Service: layout.Name, Config: n.Config, Programs: layout.Programs, Certificate: n.Certificate, Key: n.Key})
	}
	return uses
}

// serviceReader collects what one service's configuration names.
type serviceReader struct {
	root   string
	spec   serviceSpec
	config *serviceconf.Config
	uses   []ServiceUse
	// lastKey is the last key file named, for a service whose last setting
	// wins: it may be in another file than the certificate.
	lastKey string

	// certBase is the folder certificate and key names are under, when it
	// is not the configuration's own (see serviceSpec.folder).
	certBase string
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
			if _, err := rootfs.Stat(r.root, pair[0]); err == nil {
				return []ServiceUse{{Service: r.spec.layout.Name, Config: r.config.Main, Programs: r.spec.layout.Programs, Port: r.spec.layout.Port,
					Certificate: pair[0], Key: pair[1]}}
			}
		}
	}
	if len(r.uses) == 0 && r.enabled && r.spec.defaults[0] != "" {
		// TLS is on and no certificate is named: the default files.
		folder := r.folder()
		key := r.lastKey
		if key == "" {
			key = filepath.ToSlash(filepath.Join(folder, r.spec.defaults[1]))
		}
		return []ServiceUse{{Service: r.spec.layout.Name, Config: r.enabledIn, Programs: r.spec.layout.Programs, Port: r.spec.layout.Port,
			Certificate: filepath.ToSlash(filepath.Join(folder, r.spec.defaults[0])),
			Key:         key}}
	}
	if !r.spec.lastWins || len(r.uses) == 0 {
		return r.uses
	}
	last := r.uses[len(r.uses)-1]
	if last.Key = r.lastKey; last.Key == "" && r.spec.defaults[1] != "" {
		last.Key = filepath.ToSlash(filepath.Join(r.folder(), r.spec.defaults[1]))
	}
	return []ServiceUse{last}
}

// readLines reads lines one by one, in the order the service does.
func (r *serviceReader) readLines(lines []serviceconf.PlacedLine) {
	for _, line := range lines {
		r.readFile(line.Path, []serviceconf.Line{line.Line})
	}
}

// folder is the one the names of certificates and keys are under.
func (r *serviceReader) folder() string {
	if r.certBase != "" {
		return r.certBase
	}
	return r.config.Base
}

// use is a certificate named in the file config.
func (r *serviceReader) use(config, certificate string) ServiceUse {
	return ServiceUse{Service: r.spec.layout.Name, Config: config, Certificate: certificate,
		Programs: r.spec.layout.Programs, Port: r.spec.layout.Port}
}

// readFile takes the certificates and keys from the lines of one file (or
// from one line of it: see ReadServices).
func (r *serviceReader) readFile(path string, lines []serviceconf.Line) {
	// A key line comes before or after the certificate line, so the lines
	// of one file are collected first and paired afterwards.
	var certs []ServiceUse
	var keys []string
	for _, line := range lines {
		word, values := line.Word, line.Values
		if r.spec.enable != "" && word == r.spec.enable && len(values) > 0 {
			switch strings.ToLower(values[0]) {
			case "on", "true", "yes", "1":
				r.enabled, r.enabledIn = true, path
			default:
				r.enabled = false
			}
		}
		switch {
		case slices.Contains(r.spec.folder, word):
			if len(values) > 0 && strings.HasPrefix(values[0], "/") {
				r.certBase = filepath.ToSlash(filepath.Clean(values[0]))
			}
		case slices.Contains(r.spec.cert, word):
			for _, value := range values {
				certs = append(certs, r.use(path, r.certName(value)))
			}
		case slices.Contains(r.spec.chain, word):
			for _, value := range values {
				chain := r.use(path, r.certName(value))
				chain.Chain = true
				certs = append(certs, chain)
			}
		case slices.Contains(r.spec.key, word):
			for _, value := range values {
				keys = append(keys, r.certName(value))
			}
		}
		if slices.Contains(r.spec.tokenLines, word) {
			for _, value := range values {
				switch {
				case hasTokenPrefix(value, r.spec.certTokens):
					certs = append(certs, r.use(path, r.certName(afterEquals(value))))
				case hasTokenPrefix(value, r.spec.keyTokens):
					keys = append(keys, r.certName(afterEquals(value)))
				}
			}
		}
		if r.spec.word != "" {
			for i, token := range append([]string{word}, values...) {
				if i+1 > len(values) {
					break
				}
				named := []string{}
				switch token {
				case r.spec.word:
					named = []string{values[i]}
				case r.spec.listWord:
					named = serviceconf.CertListFiles(r.root, values[i])
				}
				for _, name := range named {
					if name = r.certName(name); name == "" {
						continue // it holds a variable
					}
					for _, file := range r.config.Expand(name) {
						certs = append(certs, r.use(path, file))
					}
				}
			}
		}
	}
	if len(keys) > 0 {
		r.lastKey = keys[len(keys)-1]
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
func (r *serviceReader) certName(name string) string {
	if r.certBase != "" && !strings.HasPrefix(name, "/") && !strings.Contains(name, "$") {
		return filepath.ToSlash(filepath.Join(r.certBase, name))
	}
	return r.config.Absolute(name)
}
