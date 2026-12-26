package servicereport

// The names that both the reading of services' settings and the judging of them go by.
// They are in saved results, so changing one leaves the settings saved before unjudged.

// The services whose settings are read (Setting.Service).
const (
	Nginx      = "nginx"
	Apache     = "Apache"
	PostgreSQL = "PostgreSQL"
	MariaDB    = "MariaDB"
	MySQL      = "MySQL"
	Postfix    = "Postfix"
	Dovecot    = "Dovecot"
	HAProxy    = "HAProxy"
	Exim       = "Exim"
	ProFTPD    = "ProFTPD"
	Vsftpd     = "vsftpd"
	OpenLDAP   = "OpenLDAP (slapd)"
	OpenVPN    = "OpenVPN"
	Stunnel    = "stunnel"
	Lighttpd   = "lighttpd"
	Squid      = "Squid"
	Redis      = "Redis"
	Valkey     = "Valkey"
	Coturn     = "coturn"
	Caddy      = "Caddy"
	Traefik    = "Traefik"
	Envoy      = "Envoy"
	MongoDB    = "MongoDB"
	RabbitMQ   = "RabbitMQ"
	Prosody    = "Prosody"
	Ejabberd   = "ejabberd"
	Samba      = "Samba"
	CUPS       = "CUPS"
	// CUPSClient is every program that prints through CUPS's library, and CUPS itself where it
	// sends a job on to a printer.
	CUPSClient = "CUPS client"
)

// MySQLSavedFile is the file in MySQL's data folder with the settings that were saved by
// an SQL command, which only such a command can change.
const MySQLSavedFile = "mysqld-auto.cnf"

// Settings' names (Setting.Name) that are not the word in the file alone, or that
// reading and judging both need.
const (
	// EnvoyCurves and the next three are TLS parameters of a listener.
	EnvoyCurves     = "ecdh_curves"
	EnvoyMinVersion = "tls_minimum_protocol_version"
	EnvoyMaxVersion = "tls_maximum_protocol_version"
	// EnvoyCompliance is a list of named sets of rules.
	EnvoyCompliance = "compliance_policies"
	// EnvoyUpstream starts the names of the same parameters for the servers behind Envoy.
	EnvoyUpstream = "UpstreamTlsContext "
	// EnvoySwitch is a runtime setting: false takes ML-KEM out of the default curves
	// of Envoy 1.40 and later.
	EnvoySwitch = "envoy.reloadable_features.pqc_default_ecdh_curves"

	// LighttpdCommand hands commands to OpenSSL.
	LighttpdCommand = "ssl.openssl.ssl-conf-cmd"

	// PostfixCurves and PostfixFFDHE are Postfix's two lists of groups.
	PostfixCurves = "tls_eecdh_auto_curves"
	PostfixFFDHE  = "tls_ffdhe_auto_groups"
	// PostfixPolicyProtocols is the TLS versions of one destination, in a policy table.
	PostfixPolicyProtocols = "protocols"
	// PostfixPolicyCiphers and PostfixPolicyExclude are its grade of cipher suites, and
	// those left out.
	PostfixPolicyCiphers = "ciphers"
	PostfixPolicyExclude = "exclude"

	// RabbitGroups and RabbitVersions are for messages, and RabbitPageVersions for the
	// management pages, which have settings of their own.
	RabbitGroups       = "ssl_options.supported_groups"
	RabbitVersions     = "ssl_options.versions"
	RabbitPageVersions = "management.ssl.versions"
	// RabbitPrometheusVersions is for the page of measurements.
	RabbitPrometheusVersions = "prometheus.ssl.versions"
	// RabbitWebMQTTVersions and RabbitWebSTOMPVersions are for messages over WebSocket, in two protocols.
	RabbitWebMQTTVersions  = "web_mqtt.ssl.versions"
	RabbitWebSTOMPVersions = "web_stomp.ssl.versions"
)

// Why a setting of a web server or proxy has no effect (Setting.Unused).
const (
	// UnusedNoTLS: it is in a site that takes no TLS.
	UnusedNoTLS = "no TLS"
	// UnusedOtherSite: the first site of the port decides, and it is in another.
	UnusedOtherSite = "another site decides"
	// UnusedReplaced: another setting takes its place wherever it would count.
	UnusedReplaced = "replaced"
	// UnusedNotImported: it is in a reusable piece (Caddy's) that no site imports.
	UnusedNotImported = "not imported"
	// UnusedPlace: the program does not take the setting from where it is.
	UnusedPlace = "ignored there"
)

// What a program has built in and no setting for, or none that is set. Each is listed
// as a setting, so that it is shown and counted.
const (
	// MySQLGroups are the key exchange groups of MySQL 8 and 9.
	MySQLGroups = "key_exchange_groups"
	// MySQLXComGroups are those of XCom, one of the two ways in which the members of a
	// MySQL replication group can talk to each other.
	MySQLXComGroups = "MySQL's own groups for group replication over XCom"
	// ErlangLibrary is the TLS library of an older Erlang, which RabbitMQ runs on.
	ErlangLibrary = "Erlang's TLS library"
	// EnvoyHTTP3Groups are the key exchange groups of HTTP/3 in Envoy before 1.41.
	EnvoyHTTP3Groups = "Envoy's own HTTP/3 groups"
	// EnvoyUpstreamHTTP3Groups are those of HTTP/3 to the servers behind Envoy.
	EnvoyUpstreamHTTP3Groups = "Envoy's own HTTP/3 groups for the servers behind it"
	// ProsodyList is the list in Prosody's own code.
	ProsodyList = "Prosody's own list of groups"
)

// SambaDefault is the value of Samba's "tls priority" when it is not set (4.21 to 4.25).
const SambaDefault = "NORMAL:-VERS-SSL3.0"

// EximDefault is what an Exim built with GnuTLS uses when tls_require_ciphers is not set.
const EximDefault = "NORMAL"
