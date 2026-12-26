package servicesettings

import "testing"

// Prosody has a list of groups of its own, without ML-KEM, until the global ssl
// table replaces it.
func TestProsody(t *testing.T) {
	const program, code, main = "/usr/bin/prosody", "/usr/lib/prosody/core/certmanager.lua", "/etc/prosody/prosody.cfg.lua"
	const old = "curveslist = { \"X25519\", \"P-384\" };\n"
	const own = "Prosody's own list of groups classical only default restricts"
	prosodyWith := func(text string) map[string]string { return map[string]string{program: "", code: old, main: text} }
	expect(t, "no setting", prosodyWith("VirtualHost \"a\"\n"), own)
	expect(t, "a Prosody that has it", map[string]string{program: "", code: "curveslist = {\"X25519MLKEM768\", \"X25519\"}", main: ""})
	expect(t, "its code not found", map[string]string{program: "", main: ""})
	expect(t, "not installed", map[string]string{code: old, main: ""})
	expect(t, "ML-KEM named", prosodyWith(`ssl = { curveslist = { "X25519MLKEM768", "X25519" } }`), "ssl.curveslist X25519MLKEM768:X25519")
	expect(t, "as a text", prosodyWith(`ssl = { curveslist = "X25519MLKEM768:X25519" }`), "ssl.curveslist X25519MLKEM768:X25519")
	expect(t, "not named", prosodyWith(`ssl = { curveslist = { "X25519" } }`), "ssl.curveslist X25519 restricts")
	expect(t, "worked out", prosodyWith(`ssl = { curveslist = groups }`), "ssl.curveslist $groups")
	expect(t, "for one kind of port", prosodyWith(`c2s_direct_tls_ssl = { curveslist = { "X25519MLKEM768" } }`), "c2s_direct_tls_ssl.curveslist X25519MLKEM768", own)
	expect(t, "for one host", prosodyWith("VirtualHost \"a\"\nssl = { curveslist = { \"X25519MLKEM768\" } }"), "ssl.curveslist X25519MLKEM768", own)
	expect(t, "in a host's file, then for all", map[string]string{program: "", code: old, main: "Include \"conf.d/*.cfg.lua\"\nssl = { curveslist = { \"X25519MLKEM768\" } }",
		"/etc/prosody/conf.d/a.cfg.lua": "VirtualHost \"a\"\n"}, "ssl.curveslist X25519MLKEM768")
	expect(t, "versions", prosodyWith(`ssl = { curveslist = "X25519MLKEM768"; protocol = "tlsv1_2" }; https_ssl = { protocol = "tlsv1_2+"; options = { no_tlsv1_3 = true } }`),
		"ssl.curveslist X25519MLKEM768", "ssl.protocol tlsv1_2 restricts", "https_ssl.protocol tlsv1_2+", "https_ssl.options no_tlsv1_3 restricts")
	expect(t, "other options", prosodyWith(`ssl = { curveslist = "X25519MLKEM768"; options = { "cipher_server_preference" } }`), "ssl.curveslist X25519MLKEM768")
	expect(t, "this machine only", prosodyWith(`interfaces = { "127.0.0.1", "::1" }`), "Prosody's own list of groups classical only default local restricts")
	expect(t, "one kind of port for others", prosodyWith("interfaces = { \"127.0.0.1\" }\ns2s_interfaces = { \"*\" }"), own)
}

func TestSamba(t *testing.T) {
	const program, main = "/usr/sbin/samba", "/etc/samba/smb.conf"
	const dc = "[global]\n server role = active directory domain controller\n"
	const own = "tls priority NORMAL:-VERS-SSL3.0 default restricts"
	expect(t, "a domain controller", map[string]string{program: "", main: dc}, own)
	expect(t, "a file server", map[string]string{program: "", main: "[global]\n server role = standalone server\n tls priority = NORMAL\n"})
	expect(t, "with no controller installed", map[string]string{"/usr/sbin/smbd": "", main: dc})
	expect(t, "no TLS", map[string]string{program: "", main: dc + " tls enabled = no\n"})
	expect(t, "the group added", map[string]string{program: "", main: dc + " tls priority = NORMAL:-VERS-SSL3.0:+GROUP-X25519-MLKEM768\n"},
		"tls priority NORMAL:-VERS-SSL3.0:+GROUP-X25519-MLKEM768")
	expect(t, "the last counts", map[string]string{program: "", main: dc + " tls priority = @SYSTEM\n tls priority = NORMAL\n"}, "tls priority NORMAL restricts")
	expect(t, "the system's", map[string]string{program: "", main: dc + " tls priority = @SYSTEM\n"}, "tls priority @SYSTEM")
	expect(t, "GnuTLS's default", map[string]string{program: "", main: dc + " tls priority =\n"}, "tls priority ")
}

func TestCUPS(t *testing.T) {
	const program, main = "/usr/sbin/cupsd", "/etc/cups/cupsd.conf"
	gnu, open := needing("libgnutls.so.30"), needing("libssl.so.3")
	expect(t, "no setting", map[string]string{program: gnu, main: "Port 631\n"})
	expect(t, "a highest version", map[string]string{program: open, main: "Port 631\nSSLOptions MinTLS1.2 MaxTLS1.2\n"}, "ssloptions MinTLS1.2 MaxTLS1.2 restricts")
	expect(t, "of 1.3", map[string]string{program: open, main: "SSLOptions MaxTLS1.3\n"}, "ssloptions MaxTLS1.3")
	expect(t, "not the system's", map[string]string{program: gnu, main: "SSLOptions NoSystem\n"}, "ssloptions NoSystem restricts")
	expect(t, "not the system's, in OpenSSL", map[string]string{program: open, main: "SSLOptions NoSystem\n"})
	expect(t, "taken back", map[string]string{program: gnu, main: "SSLOptions NoSystem None\n"}, "ssloptions NoSystem None")
	expect(t, "the last counts", map[string]string{program: gnu, main: "SSLOptions MaxTLS1.2\nSSLOptions None\n"}, "ssloptions None")
	expect(t, "this machine only", map[string]string{program: gnu, main: "Listen localhost:631\nListen /run/cups/cups.sock\nSSLOptions MaxTLS1.2\n"}, "ssloptions MaxTLS1.2 local restricts")
	expect(t, "one address for others", map[string]string{program: gnu, main: "Listen localhost:631\nListen *:631\nSSLOptions MaxTLS1.2\n"}, "ssloptions MaxTLS1.2 restricts")

	// What prints has a file of its own, and needs no server.
	const library, client = "/usr/lib/x86_64-linux-gnu/libcups.so.2", "/etc/cups/client.conf"
	expect(t, "a client", map[string]string{library: gnu, client: "ServerName print.example\nSSLOptions NoSystem\nSSLOptions MaxTLS1.2\n"}, "ssloptions MaxTLS1.2 restricts")
	expect(t, "a client, not the system's", map[string]string{library: gnu, client: "SSLOptions NoSystem\n"}, "ssloptions NoSystem restricts")
	expect(t, "a client with OpenSSL", map[string]string{library: open, client: "SSLOptions NoSystem\n"})
	expect(t, "a client with nothing set", map[string]string{library: gnu, client: "ServerName print.example\n"})
	expect(t, "a client's file left behind", map[string]string{client: "SSLOptions MaxTLS1.2\n"})
}

// Files that ejabberd's settings include.
func TestEjabberdIncludes(t *testing.T) {
	const more = "/etc/ejabberd/tls.yml"
	with := func(main, file, text string) map[string]string {
		return map[string]string{"/usr/sbin/ejabberdctl": "", "/etc/ejabberd/ejabberd.yml": main, file: text}
	}
	const no3, no2 = "c2s_protocol_options: [no_tlsv1_3]\n", "c2s_protocol_options: [no_tlsv1_2]\n"
	const restricts = "c2s_protocol_options no_tlsv1_3 restricts"
	expect(t, "one file", with("include_config_file: "+more+"\n", more, no3), restricts)
	expect(t, "a list, and both count", with(no2+"include_config_file:\n  - "+more+"\n", more, no3), "c2s_protocol_options no_tlsv1_2", restricts)
	expect(t, "a name in the database's folder", with("include_config_file: tls.yml\n", "/var/lib/ejabberd/tls.yml", no3), restricts)
	expect(t, "not allowed", with("include_config_file:\n  "+more+":\n    disallow: [c2s_protocol_options]\n", more, no3+"s2s_protocol_options: [no_tlsv1_3]\n"),
		"s2s_protocol_options no_tlsv1_3 restricts")
	expect(t, "only others allowed", with("include_config_file:\n  "+more+":\n    allow_only:\n      - s2s_ciphers\n", more, no3))
	expect(t, "its macros count all the same", with("c2s_protocol_options: MINE\ninclude_config_file:\n  "+more+":\n    allow_only:\n      - acl\n", more, "define_macro:\n  MINE: [no_tlsv1_3]\n"), restricts)
	expect(t, "itself", with(no3+"include_config_file: /etc/ejabberd/ejabberd.yml\n", more, ""), restricts)
	expect(t, "none there", with(no3+"include_config_file: /nowhere.yml\n", more, ""), restricts)
}

func TestEjabberd(t *testing.T) {
	const main = "/etc/ejabberd/ejabberd.yml"
	with := func(text string) map[string]string { return map[string]string{"/usr/sbin/ejabberdctl": "", main: text} }
	expect(t, "nothing set", with("hosts:\n  - a.example\nlisten:\n  -\n    port: 5222\n"))
	expect(t, "TLS 1.3 off", with("c2s_protocol_options: [\"no_sslv3\", \"no_tlsv1_3\"]\ns2s_protocol_options:\n  - no_sslv3\n"),
		"c2s_protocol_options no_sslv3 no_tlsv1_3 restricts", "s2s_protocol_options no_sslv3")
	expect(t, "a macro, as in Debian", with("define_macro:\n  'TLS_OPTIONS':\n    - \"no_sslv3\"\n    - \"no_tlsv1_3\"\nc2s_protocol_options: 'TLS_OPTIONS'\n"),
		"c2s_protocol_options no_sslv3 no_tlsv1_3 restricts")
	expect(t, "one text", with("c2s_protocol_options: \"no_sslv3|no_tlsv1_3\"\n"), "c2s_protocol_options no_sslv3|no_tlsv1_3 restricts")
	expect(t, "one domain", with("host_config:\n  a.example:\n    c2s_protocol_options: [no_tlsv1_3]\n"),
		"host_config.a.example.c2s_protocol_options no_tlsv1_3 restricts")
	expect(t, "a listener's", with("listen:\n  -\n    port: 443\n    module: ejabberd_http\n    protocol_options: [no_tlsv1_3]\n  -\n    port: 5222\n"),
		"listen.protocol_options no_tlsv1_3 restricts")
	expect(t, "a listener's ciphers", with("listen:\n  -\n    port: 443\n    module: ejabberd_http\n    ciphers: \"HIGH:!kRSA\"\n"), "listen.ciphers HIGH:!kRSA")
	expect(t, "ciphers of something else", with("modules:\n  mod_x:\n    ciphers: HIGH\n"))
	expect(t, "ciphers", with("c2s_ciphers: \"HIGH:!aNULL\"\n"), "c2s_ciphers HIGH:!aNULL")
	expect(t, "not installed", map[string]string{main: "c2s_protocol_options: [no_tlsv1_3]\n"})
	expect(t, "its own installer", map[string]string{"/opt/ejabberd-26.12/bin/ejabberdctl": "", "/opt/ejabberd/conf/ejabberd.yml": "c2s_protocol_options: [no_tlsv1_3]\n"},
		"c2s_protocol_options no_tlsv1_3 restricts")
}
