package servicesettings

import (
	"slices"
	"strings"
	"testing"
)

// Whether TLS is used, and which protocols settings are in force, for each
// way of switching it on. The old switches count only while the level is not
// set (tried with 3.8.5).
func TestPostfixLevels(t *testing.T) {
	const protocols = "smtpd_tls_protocols = TLSv1.3\nsmtpd_tls_mandatory_protocols = TLSv1.3\n" +
		"smtp_tls_protocols = TLSv1.3\nsmtp_tls_mandatory_protocols = TLSv1.3\n"
	receives, sends := []string{"smtpd_tls_protocols"}, []string{"smtp_tls_protocols"}
	mustReceive, mustSend := []string{"smtpd_tls_mandatory_protocols"}, []string{"smtp_tls_mandatory_protocols"}
	for _, test := range []struct {
		config string
		want   []string
	}{
		{"", nil},
		{"smtpd_tls_security_level = none", nil},
		{"smtpd_tls_security_level = may", receives},
		{"smtpd_tls_security_level = Encrypt", mustReceive},
		{"smtpd_use_tls = yes", receives},
		{"smtpd_enforce_tls = yes", mustReceive},
		{"smtpd_tls_security_level = none\nsmtpd_enforce_tls = yes", nil},
		{"smtpd_tls_security_level = may\nsmtpd_enforce_tls = yes", receives},
		{"smtpd_tls_security_level =\nsmtpd_enforce_tls = yes", mustReceive},
		{"smtp_tls_security_level = may", sends},
		{"smtp_use_tls = yes", sends},
		{"smtp_enforce_tls = yes", mustSend},
		{"smtp_tls_security_level = dane", append(slices.Clone(sends), mustSend...)},
		{"smtp_tls_security_level = secure", mustSend},
		{"smtpd_tls_security_level = may\nsmtp_tls_security_level = may", append(slices.Clone(receives), sends...)},
	} {
		root := t.TempDir()
		write(t, root, "/usr/lib/postfix/sbin/master", "")
		write(t, root, "/usr/libexec/postfix/master", "")
		write(t, root, "/etc/postfix/main.cf", protocols+test.config+"\n")
		got := []string(nil)
		for _, s := range read(root) {
			if strings.HasSuffix(s.Name, "_protocols") {
				got = append(got, s.Name)
			}
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%q: got %q, want %q", test.config, got, test.want)
		}
	}
}

// A library that does not hold a version, or is not there, gives none.
func TestPostfixVersion(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/lib64/postfix/libpostfix-global.so", "nothing here")
	if got := postfixVersion(root); got != "" {
		t.Errorf("got %q", got)
	}
	write(t, root, "/usr/local/lib/postfix/libpostfix-global.so", "x\x003.11-20250101\x00y")
	if got := postfixVersion(root); got != "3.11-20250101" {
		t.Errorf("got %q", got)
	}
}

// The setting that counts in Dovecot is the last one read, an included file
// being read where its line stands (tried with 2.3.21).
func TestDovecotOrder(t *testing.T) {
	expect(t, "around an include", map[string]string{"/usr/sbin/dovecot": "",
		"/etc/dovecot/dovecot.conf":        "ssl_curve_list = prime256v1\n!include conf.d/*.conf\nssl_min_protocol = TLSv1.3\n",
		"/etc/dovecot/conf.d/10-ssl.conf":  "ssl_curve_list = X25519MLKEM768\nssl_min_protocol = TLSv1.1\n",
		"/etc/dovecot/conf.d/10-mail.conf": "namespace inbox {\n}\n"},
		"ssl_curve_list X25519MLKEM768", "ssl_min_protocol TLSv1.3")
}

func TestDovecotWhereTLSIsOn(t *testing.T) {
	const curves = "ssl_curve_list = prime256v1\n"
	block := func(lines string) string { return "remote 10.0.0.0/8 {\n" + lines + "}\n" }
	for name, test := range map[string]struct {
		config string
		want   []string
	}{
		"not said, which is on":       {curves, []string{"ssl_curve_list prime256v1 restricts"}},
		"off":                         {"ssl = no\n" + curves, nil},
		"off but for a block":         {"ssl = no\n" + curves + block("  ssl = yes\n"), []string{"ssl_curve_list prime256v1 restricts"}},
		"off, and in a block":         {"ssl = no\n" + curves + block("  ssl = no\n"), nil},
		"off, and a block says more":  {"ssl = no\n" + curves + block("  mail_debug = yes\n"), nil},
		"on after a nested block":     {"a {\n b {\n }\n}\nssl = no\n" + curves, nil},
		"a stray closing brace":       {"}\n" + curves, []string{"ssl_curve_list prime256v1 restricts"}},
		"a block's other settings":    {block("  mail_debug = yes\n"), nil},
		"open to other machines":      {"listen = 127.0.0.1, 192.0.2.1\n" + curves, []string{"ssl_curve_list prime256v1 restricts"}},
		"a comment after a tab":       {"ssl_min_protocol = TLSv1.2\t#was TLSv1\n", []string{"ssl_min_protocol TLSv1.2"}},
		"all of 127.0.0.0/8 is local": {"listen = 127.0.0.53\n" + curves, []string{"ssl_curve_list prime256v1 local restricts"}},
	} {
		expect(t, name, map[string]string{"/usr/sbin/dovecot": "", "/etc/dovecot/dovecot.conf": test.config}, test.want...)
	}
}

func TestEximLists(t *testing.T) {
	const curve = "tls_eccurve = prime256v1\n"
	open, local := "tls_eccurve prime256v1 restricts", "tls_eccurve prime256v1 local restricts"
	for config, want := range map[string]string{
		"local_interfaces = 127.0.0.1\n":               local,
		"local_interfaces = 127.0.0.1 : 192.0.2.1\n":   open,
		"local_interfaces = <; ::1 ; 2001:db8::1\n":    open,
		"local_interfaces =\n":                         open,
		"tls_advertise_hosts = *\n":                    open,
		"local_interfaces = 127.0.0.1 : 127.0.0.2 :\n": local,
	} {
		expect(t, config, map[string]string{"/usr/sbin/exim": "", "/etc/exim/exim.conf": config + curve}, want)
	}
	// Worked out for each connection, so not judged.
	expect(t, "expanded", map[string]string{"/usr/sbin/exim": "",
		"/etc/exim/exim.conf": "tls_eccurve = ${if eq{$tls_in_sni}{a}{auto}{P-521}}\nopenssl_options =\n"},
		"tls_eccurve ${if eq{$tls_in_sni}{a}{auto}{P-521}}")
	expect(t, "other options", map[string]string{"/usr/sbin/exim": "",
		"/etc/exim/exim.conf": "openssl_options = +no_tlsv1_1\n"}, "openssl_options +no_tlsv1_1")
}

// What Exim was seen to offer other mail servers is in exim.go.
func TestEximSending(t *testing.T) {
	t.Parallel()
	const (
		config  = "/etc/exim/exim.conf"
		no13    = "openssl_options = +no_tlsv1_3\n"
		off     = "tls_advertise_hosts =\n"
		local   = "local_interfaces = 127.0.0.1\n"
		router  = "begin routers\nout:\n  driver = dnslookup\n  transport = remote\n"
		smtp    = "begin transports\nfiles:\n  driver = appendfile\nremote:\n  driver = smtp\n"
		ciphers = "  tls_require_ciphers = AES128-SHA256\n"
		listed  = "transport tls_require_ciphers AES128-SHA256"
		held    = "openssl_options +no_tlsv1_3 restricts"

		own        = "tls_require_ciphers NORMAL default restricts"
		ownSending = "transport tls_require_ciphers NORMAL default restricts"
		parts      = ".ifdef _HAVE_TLS\n.ifdef _HAVE_OPENSSL\n  tls_require_ciphers = HIGH\n.endif\n" +
			".ifdef _HAVE_GNUTLS\n  tls_require_ciphers = SECURE192\n.endif\n.endif\n"
		hosts    = "begin routers\nhubbed_hosts:\n  driver = manualroute\n  transport = remote\n  domains = \"${if exists{"
		hostsEnd = "}\\\n     {partial-lsearch;/x}\\\n   fail}\"\n"
		// As Debian writes it: one file for every kind of server.
		debian = "MAIN_LOCAL_INTERFACES=<; 127.0.0.1 ; ::1\nlocal_interfaces = MAIN_LOCAL_INTERFACES\n" +
			"begin routers\n.ifdef DCconfig_internet\nout:\n  driver = dnslookup\n  transport = remote\n.endif\n" + smtp
	)
	openSSL, gnuTLS := needing("libssl.so.3"), needing("libgnutls.so.30")
	for name, test := range map[string]struct {
		program, text string
		want          []string
	}{
		"TLS for sending alone":         {openSSL, off + no13 + router + smtp, []string{held}},
		"TLS for neither":               {openSSL, off + no13 + router + smtp + "  hosts_avoid_tls = *\n", nil},
		"some are avoided":              {openSSL, off + no13 + router + smtp + "  hosts_avoid_tls = 192.0.2.1\n", []string{held}},
		"takes mail from here, sends":   {openSSL, local + no13 + router + smtp, []string{held}},
		"takes mail from here":          {openSSL, local + no13, []string{"openssl_options +no_tlsv1_3 local restricts"}},
		"curves are not for sending":    {openSSL, off + "tls_eccurve = prime256v1\n" + router + smtp, nil},
		"ciphers of a transport":        {openSSL, router + smtp + ciphers, []string{listed}},
		"a transport that is not used":  {openSSL, smtp + ciphers, nil},
		"a transport chosen by message": {openSSL, "begin routers\nr:\n  transport = ${if eq{a}{b}{remote}{x}}\n" + smtp + ciphers, []string{listed}},
		"a transport in a route":        {openSSL, "begin routers\nr:\n  route_list = * mail.test remote\n" + smtp + ciphers, []string{listed}},
		"ciphers of another transport":  {openSSL, router + smtp + "other:\n  driver = smtp\n" + ciphers, nil},
		"GnuTLS, no TLS 1.3": {gnuTLS, router + smtp + "  tls_require_ciphers = NORMAL:-VERS-TLS1.3\n",
			[]string{own, "transport tls_require_ciphers NORMAL:-VERS-TLS1.3 restricts"}},
		"GnuTLS, no ML-KEM": {gnuTLS, "tls_require_ciphers = NORMAL\n", []string{"tls_require_ciphers NORMAL restricts"}},
		"GnuTLS, ML-KEM":    {gnuTLS, "tls_require_ciphers = NORMAL:+GROUP-X25519-MLKEM768\n", []string{"tls_require_ciphers NORMAL:+GROUP-X25519-MLKEM768"}},
		"GnuTLS, a macro":   {gnuTLS, router + smtp + "  tls_require_ciphers = REMOTE_CIPHERS\n", []string{own, "transport tls_require_ciphers REMOTE_CIPHERS"}},
		// With nothing set, GnuTLS's "NORMAL" set is asked for.
		"GnuTLS, nothing set":      {gnuTLS, "", []string{own}},
		"GnuTLS, set to nothing":   {gnuTLS, "tls_require_ciphers =\n", []string{own}},
		"GnuTLS, takes no TLS":     {gnuTLS, off, nil},
		"GnuTLS, from here":        {gnuTLS, local, []string{"tls_require_ciphers NORMAL default local restricts"}},
		"GnuTLS, sends":            {gnuTLS, off + router + smtp, []string{ownSending}},
		"GnuTLS, one of two sends": {gnuTLS, off + router + "begin routers\nr:\n  transport = other\n" + smtp + "other:\n  driver = smtp\n  tls_require_ciphers = SECURE128\n", []string{"transport tls_require_ciphers SECURE128 restricts", ownSending}},
		"GnuTLS, both the same":    {gnuTLS, off + router + "begin routers\nr:\n  transport = other\n" + smtp + "other:\n  driver = smtp\n", []string{ownSending}},
		// Exim's own example has a list for each library.
		"the GnuTLS part":             {gnuTLS, off + router + smtp + parts, []string{"transport tls_require_ciphers SECURE192 restricts"}},
		"the OpenSSL part":            {openSSL, off + router + smtp + parts, []string{"transport tls_require_ciphers HIGH"}},
		"neither is known":            {"", off + router + smtp + parts, []string{"transport tls_require_ciphers SECURE192 restricts"}},
		"a file for hosts, not there": {gnuTLS, off + "DIR=/etc/exim4\n" + hosts + "DIR/none" + hostsEnd + smtp, nil},
		"a file for hosts":            {gnuTLS, off + "DIR=/etc/exim\n" + hosts + "DIR/exim.conf" + hostsEnd + smtp, []string{ownSending}},
		"another router beside it":    {gnuTLS, off + hosts + "/none" + hostsEnd + "out:\n  transport = remote\n" + smtp, []string{ownSending}},
		"OpenSSL, nothing set":        {openSSL, router + smtp, nil},
		"Debian's, for this machine":  {gnuTLS, debian, []string{"tls_require_ciphers NORMAL default local restricts"}},
		"Debian's, internet":          {gnuTLS, "DCconfig_internet=1\n" + debian, []string{"tls_require_ciphers NORMAL default local restricts", ownSending}},
	} {
		expect(t, name, map[string]string{"/usr/sbin/exim": test.program, config: test.text}, test.want...)
	}
}

// A service that has been removed can leave its configuration behind: nothing
// of it is read.
func TestRemovedServices(t *testing.T) {
	expect(t, "configurations with no programs", map[string]string{
		"/etc/dovecot/dovecot.conf":           "ssl_curve_list = prime256v1\n",
		"/etc/exim/exim.conf":                 "tls_eccurve = prime256v1\n",
		"/etc/haproxy/haproxy.cfg":            "bind :443 ssl curves prime256v1\n",
		"/etc/my.cnf":                         "[mysqld]\ntls_version = TLSv1.2\n",
		"/etc/nginx/nginx.conf":               "server {\n ssl_certificate /x;\n ssl_ecdh_curve prime256v1;\n}\n",
		"/etc/openldap/slapd.conf":            "TLSCertificateFile /x\nTLSECName prime256v1\n",
		"/etc/postfix/main.cf":                "smtpd_tls_security_level = may\ntls_eecdh_auto_curves = prime256v1\n",
		"/var/lib/pgsql/data/postgresql.conf": "ssl = on\nssl_groups = 'prime256v1'\n",
		"/etc/proftpd.conf":                   "TLSEngine on\nTLSECDHCurve prime256v1\n",
		"/etc/vsftpd.conf":                    "ssl_enable=YES\nssl_tlsv1_3=NO\n",
	})
}
