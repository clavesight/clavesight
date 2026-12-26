package serviceconf

import "github.com/clavesight/clavesight/internal/data/report/servicereport"

// Where the configuration of each service is, on Linux and FreeBSD.

var (
	Nginx = Layout{
		Name: servicereport.Nginx, Programs: []string{"nginx"},
		Files:   []File{{Glob: "/etc/nginx/nginx.conf"}, {Glob: "/usr/local/etc/nginx/nginx.conf"}},
		Include: []string{"include"}, Blocks: BlocksBraces, Semicolons: true,
	}
	Apache = Layout{
		Name: servicereport.Apache, Programs: []string{"apache2", "httpd", "httpd-prefork", "httpd-worker", "httpd-event"}, // the last three are SUSE's
		Files: []File{
			{Glob: "/etc/apache2/apache2.conf"},                              // Debian, Ubuntu
			{Glob: "/etc/httpd/conf/httpd.conf", Base: "/etc/httpd"},         // Red Hat family
			{Glob: "/usr/local/etc/apache24/httpd.conf", Base: "/usr/local"}, // FreeBSD
			{Glob: "/etc/apache2/httpd.conf"},                                // SUSE
			// Docker's official image, and built from source.
			{Glob: "/usr/local/apache2/conf/httpd.conf", Base: "/usr/local/apache2"},
		},
		Include: []string{"include", "includeoptional"}, Blocks: BlocksTags, Backslash: true,
		Modules: apacheModules,
		Conditions: []Start{
			{Unit: "httpd", Program: "httpd", Options: []string{"/etc/sysconfig/httpd"}, Variables: []string{"OPTIONS"}},                               // Red Hat family
			{Unit: "apache2", Also: []string{"httpd"}, Program: "apachectl", Sourced: "/etc/apache2/envvars", Variables: []string{"APACHE_ARGUMENTS"}}, // Debian, Ubuntu
			{Unit: "apache2", Also: []string{"httpd"}, Program: "start_apache2", Script: suseApache},                                                   // SUSE
		},
	}
	Postfix = Layout{
		Name: servicereport.Postfix, Programs: []string{"postfix/sbin/master", "postfix/master"}, Several: true, Continued: true,
		Files: []File{{Glob: "/etc/postfix/main.cf"}, {Glob: "/usr/local/etc/postfix/main.cf"}},
	}
	Dovecot = Layout{
		Name: servicereport.Dovecot, Programs: []string{"dovecot"},
		Files:   []File{{Glob: "/etc/dovecot/dovecot.conf"}, {Glob: "/usr/local/etc/dovecot/dovecot.conf"}},
		Include: []string{"!include", "!include_try"},
	}
	HAProxy = Layout{
		Name: servicereport.HAProxy, Programs: []string{"haproxy"}, NamedFolder: ".cfg",
		Files: []File{{Glob: "/etc/haproxy/haproxy.cfg"}, {Glob: "/usr/local/etc/haproxy.conf"},
			{Glob: "/usr/local/etc/haproxy/haproxy.cfg"}}, // Docker's official image
	}
	Mosquitto = Layout{
		Name: "Mosquitto", Programs: []string{"mosquitto"},
		Files:   []File{{Glob: "/etc/mosquitto/mosquitto.conf"}, {Glob: "/usr/local/etc/mosquitto/mosquitto.conf"}},
		Include: []string{"include_dir"}, FolderFiles: ".conf",
	}
	Vsftpd = Layout{
		Name: servicereport.Vsftpd, Programs: []string{"vsftpd"},
		Files: []File{{Glob: "/etc/vsftpd.conf"}, {Glob: "/etc/vsftpd/vsftpd.conf"}, {Glob: "/usr/local/etc/vsftpd.conf"}},
	}
	ProFTPD = Layout{
		Name: servicereport.ProFTPD, Programs: []string{"proftpd"},
		Files:   []File{{Glob: "/etc/proftpd/proftpd.conf"}, {Glob: "/etc/proftpd.conf"}, {Glob: "/usr/local/etc/proftpd.conf"}},
		Include: []string{"include"},
		Modules: proftpdModules,
		Conditions: []Start{{Unit: "proftpd", Program: "proftpd", Variables: []string{"PROFTPD_OPTIONS", "OPTIONS"},
			Options: []string{"/etc/sysconfig/proftpd", "/etc/default/proftpd"}}}, // Red Hat family; Debian, Ubuntu
	}
	Samba = Layout{
		Name: servicereport.Samba, Programs: []string{"smbd", "samba"}, JoinWords: true,
		Files:   []File{{Glob: "/etc/samba/smb.conf"}, {Glob: "/usr/local/etc/smb4.conf"}, {Glob: "/usr/local/etc/samba4/smb.conf"}},
		Include: []string{"include"},
	}
	Squid = Layout{
		Name: servicereport.Squid, Programs: []string{"squid", "squid-openssl", "squid-gnutls"},
		Files:   []File{{Glob: "/etc/squid/squid.conf"}, {Glob: "/usr/local/etc/squid/squid.conf"}, {Glob: "/etc/squid3/squid.conf"}},
		Include: []string{"include"},
	}
	// CUPS is the printing system, whose web pages and printing use TLS.
	CUPS = Layout{
		Name: servicereport.CUPS, Programs: []string{"cupsd"},
		Files: []File{{Glob: "/etc/cups/cupsd.conf"}, {Glob: "/usr/local/etc/cups/cupsd.conf"}},
	}
	// CUPSClient is what prints. A user's own settings, in ~/.cups, are not read.
	CUPSClient = Layout{
		Name:  servicereport.CUPSClient,
		Files: []File{{Glob: "/etc/cups/client.conf"}, {Glob: "/usr/local/etc/cups/client.conf"}},
	}
	Lighttpd = Layout{
		Name: servicereport.Lighttpd, Programs: []string{"lighttpd"},
		Files:   []File{{Glob: "/etc/lighttpd/lighttpd.conf"}, {Glob: "/usr/local/etc/lighttpd/lighttpd.conf"}},
		Include: []string{"include"}, Lighttpd: true,
	}
	// Redis's server is a link to its checking tool in Debian and Ubuntu, and what runs has
	// that name then. Valkey's is the same.
	Redis = Layout{
		Name: servicereport.Redis, Programs: []string{"redis-server", "redis-check-rdb"},
		Files: []File{{Glob: "/etc/redis/*.conf"}, {Glob: "/etc/redis.conf"}, {Glob: "/usr/local/etc/redis.conf"},
			{Glob: "/usr/local/etc/redis/*.conf"},        // as the official image's page says to
			{Glob: "/opt/bitnami/redis/etc/redis.conf"}}, // Bitnami's images
		Include: []string{"include"},
	}
	// Valkey is the open fork of Redis, with the same settings and more.
	Valkey = Layout{
		Name: servicereport.Valkey, Programs: []string{"valkey-server", "valkey-check-rdb"},
		Files: []File{{Glob: "/etc/valkey/*.conf"}, {Glob: "/etc/valkey.conf"}, {Glob: "/usr/local/etc/valkey.conf"},
			{Glob: "/usr/local/etc/valkey/*.conf"},         // as the official image's page says to
			{Glob: "/opt/bitnami/valkey/etc/valkey.conf"}}, // Bitnami's images
		Include: []string{"include"},
	}
	// Coturn is the TURN server of Jitsi Meet and of many other WebRTC and
	// VoIP setups.
	Coturn = Layout{
		Name: servicereport.Coturn, Programs: []string{"turnserver"},
		Files: []File{{Glob: "/etc/turnserver.conf"}, {Glob: "/etc/coturn/turnserver.conf"},
			{Glob: "/usr/local/etc/turnserver.conf"}, {Glob: "/usr/local/etc/coturn/turnserver.conf"}},
	}
	OpenVPN = Layout{
		Name: servicereport.OpenVPN, Programs: []string{"openvpn"},
		Files: []File{{Glob: "/etc/openvpn/*.conf"}, {Glob: "/etc/openvpn/server/*.conf"}, {Glob: "/etc/openvpn/client/*.conf"},
			{Glob: "/usr/local/etc/openvpn/*.conf"}},
		Include: []string{"config"},
	}
	// Stunnel: Debian names the program stunnel4, and starts one for every
	// file in the folder.
	Stunnel = Layout{
		Name: servicereport.Stunnel, Programs: []string{"stunnel", "stunnel4"},
		Files:   []File{{Glob: "/etc/stunnel/*.conf"}, {Glob: "/usr/local/etc/stunnel/*.conf"}},
		Include: []string{"include"}, Blocks: BlocksSections,
	}
	PostgreSQL = Layout{
		Name: servicereport.PostgreSQL, Programs: []string{"postgres", "postmaster"},
		Files: []File{
			{Glob: "/etc/postgresql/*/*/postgresql.conf"},    // Debian, Ubuntu
			{Glob: "/var/lib/pgsql/data/postgresql.conf"},    // Red Hat family
			{Glob: "/var/lib/pgsql/*/data/postgresql.conf"},  // Red Hat family, PGDG packages
			{Glob: "/var/db/postgres/data*/postgresql.conf"}, // FreeBSD
			{Glob: "/usr/local/pgsql/data/postgresql.conf"},  // built from source
			// Docker's official image: to version 17, and from 18.
			{Glob: "/var/lib/postgresql/data/postgresql.conf"},
			{Glob: "/var/lib/postgresql/*/docker/postgresql.conf"},
		},
		Include: []string{"include", "include_if_exists", "include_dir"}, FolderFiles: ".conf",
	}
	// RabbitMQ's files are one configuration, read in this order; RabbitMQLines reads them, and
	// two more that are not made of lines (rabbitmq.go). It runs in
	// Erlang's own program, which other programs written in Erlang use too.
	RabbitMQ = Layout{
		Name: servicereport.RabbitMQ, Programs: []string{"beam.smp"},
		Files: []File{{Glob: "/etc/rabbitmq/rabbitmq.conf"}, {Glob: "/etc/rabbitmq/conf.d/*.conf"},
			{Glob: "/usr/local/etc/rabbitmq/rabbitmq.conf"}, {Glob: "/usr/local/etc/rabbitmq/conf.d/*.conf"}},
	}
	// MariaDB's and MySQL's settings count only in the server's sections:
	// the same words under [client] are the client's own.
	MariaDB = Layout{
		Name: "MariaDB/MySQL", Programs: []string{"mariadbd", "mysqld"},
		Sections: []string{"mysqld", "server", "mariadb"},
		Files: []File{
			{Glob: "/etc/mysql/my.cnf"}, {Glob: "/etc/my.cnf"}, {Glob: "/usr/local/etc/mysql/my.cnf"},
			{Glob: "/usr/local/etc/my.cnf"},
		},
		Include: []string{"!include", "!includedir"}, FolderFiles: ".cnf",
	}
	// Exim: Debian's own configuration is generated from conf.d, and
	// config.autogenerated is what runs.
	Exim = Layout{
		Name: servicereport.Exim, Programs: []string{"exim4", "exim"}, Exim: true,
		Include: []string{".include", ".include_if_exists"},
		Files: []File{
			{Glob: "/var/lib/exim4/config.autogenerated"}, {Glob: "/etc/exim4/exim4.conf"},
			{Glob: "/etc/exim/exim.conf"}, {Glob: "/usr/local/etc/exim/configure"},
		},
	}
	// SlapdDatabase is OpenLDAP configured in its own database (cn=config),
	// and SlapdFile is OpenLDAP configured in slapd.conf.
	SlapdDatabase = Layout{
		Name: servicereport.OpenLDAP, Programs: []string{"slapd"}, LDIF: true,
		Files: []File{{Glob: "/etc/ldap/slapd.d/cn=config.ldif"}, {Glob: "/etc/openldap/slapd.d/cn=config.ldif"}},
	}
	SlapdFile = Layout{
		Name: servicereport.OpenLDAP, Programs: []string{"slapd"},
		Files: []File{
			{Glob: "/etc/ldap/slapd.conf"}, {Glob: "/etc/openldap/slapd.conf"}, {Glob: "/usr/local/etc/openldap/slapd.conf"},
		},
		Include: []string{"include"},
	}
	// Prosody's configuration is a Lua file. Prosody runs as "lua", so its
	// port tells whether it is running.
	Prosody = Layout{
		Name: servicereport.Prosody, Port: 5222, Lua: true,
		Files:   []File{{Glob: "/etc/prosody/prosody.cfg.lua"}, {Glob: "/usr/local/etc/prosody/prosody.cfg.lua"}},
		Include: []string{"include"},
	}
)
