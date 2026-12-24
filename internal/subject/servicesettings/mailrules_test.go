package servicesettings

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// Every way Postfix takes a protocols setting, as Postfix 3.8.5 answered with
// it: whether TLS 1.3 was left on. named are the versions it names.
func TestPostfixProtocols(t *testing.T) {
	for _, test := range []struct {
		value string
		tls13 bool
		named []string
	}{
		{"", true, []string{}},
		{">=TLSv1.2", true, []string{"TLSv1.2"}},
		{">=TLSv1.2, <=TLSv1.3", true, []string{"TLSv1.2"}},
		{">=TLSv1.2, <=TLSv1.2", false, []string{"TLSv1.2"}},
		// Versions by number; 0305 is one still to come.
		{">=0303, <=0305", true, []string{"TLSv1.2"}},
		{">=0301 <=0304", true, []string{"TLSv1"}},
		{">=TLSv1.2, <=0303", false, []string{"TLSv1.2"}},
		{"!SSLv2:!SSLv3", true, []string{}},
		{"!TLSv1, !TLSv1.3", false, []string{}},
		{"TLSv1.2 TLSv1.3 !TLSv1.3", false, []string{"TLSv1.2", "TLSv1.3"}},
		{"TLSv1.2,TLSv1.1", false, []string{"TLSv1.2", "TLSv1.1"}},
		{"TLSv1.3:TLSv1.2", true, []string{"TLSv1.3", "TLSv1.2"}},
		{"tlsv1.3", true, []string{"tlsv1.3"}},
	} {
		if got := postfixLeavesTLS13(test.value); got != test.tls13 {
			t.Errorf("%q leaves TLS 1.3 on: %t, want %t", test.value, got, test.tls13)
		}
		if got := postfixNamed(test.value); !slices.Equal(got, test.named) {
			t.Errorf("%q names %q, want %q", test.value, got, test.named)
		}
	}
}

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
		for _, s := range Read(root) {
			if strings.HasSuffix(s.Name, "_protocols") {
				got = append(got, s.Name)
			}
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%q: got %q, want %q", test.config, got, test.want)
		}
	}
}

// What Postfix's lists rule out, and the way to change them, depend on its version.
// advice is part of the fix, "" for a list that is well.
func TestPostfixListsByVersion(t *testing.T) {
	const byName, remove, empty, upgrade = "add `X25519MLKEM768`", "remove the line", "to nothing", "upgrade to Postfix 3.11"
	for _, test := range []struct {
		version, name, value string
		isDefault            bool
		advice               string
	}{
		{"", servicereport.PostfixCurves, "prime256v1", false, byName},
		{"", servicereport.PostfixCurves, "X25519MLKEM768", false, ""},
		{"", servicereport.PostfixCurves, "", false, ""},
		{"", servicereport.PostfixCurves, "$other", false, ""},
		{"3.5.9", servicereport.PostfixCurves, "", false, upgrade},
		{"3.6.16", servicereport.PostfixCurves, "", false, upgrade},
		{"3.6.17", servicereport.PostfixCurves, "", false, ""},
		{"3.7.13", servicereport.PostfixCurves, "", false, ""},
		{"3.7.13", servicereport.PostfixCurves, "X25519", false, empty},
		{"3.8.7", servicereport.PostfixCurves, "", false, upgrade},
		{"3.8.8", servicereport.PostfixCurves, "", false, ""},
		{"3.8.8", servicereport.PostfixCurves, postfixOldCurves, true, empty},
		{"3.9.1", servicereport.PostfixCurves, "", false, upgrade},
		{"3.9.2", servicereport.PostfixCurves, "", false, ""},
		{"3.10.6", servicereport.PostfixCurves, postfixOldCurves, true, "set `tls_eecdh_auto_curves` to `X25519MLKEM768"},
		{"3.10.6", servicereport.PostfixCurves, "X25519", false, byName},
		{"3.10.0", servicereport.PostfixCurves, "X25519MLKEM768", false, ""},
		{"3.11-20250101", servicereport.PostfixCurves, "X25519", false, remove},
		{"4.0.1", servicereport.PostfixCurves, "X25519", false, byName}, // not one whose rules are known
		{"3.7.13", servicereport.PostfixFFDHE, "", false, ""},
		{"3.8.7", servicereport.PostfixFFDHE, "ffdhe2048", false, ""}, // the other list has the answer
		{"3.8.8", servicereport.PostfixFFDHE, "ffdhe2048", false, empty},
		{"3.10.6", servicereport.PostfixFFDHE, postfixOldFFDHE, true, empty},
		{"3.10.6", servicereport.PostfixFFDHE, "", false, ""},
		{"", servicereport.PostfixFFDHE, "ffdhe2048", false, ""},
	} {
		s := servicereport.Setting{Service: "Postfix", Version: test.version, Name: test.name, Value: test.value, Default: test.isDefault}
		why, fix := postfixRestriction(s, nil)
		if (test.advice == "") != (why == "") || !strings.Contains(fix, test.advice) || (why == "") != (fix == "") {
			t.Errorf("%q, %s %q: why %q, fix %q; want advice %q", test.version, test.name, test.value, why, fix, test.advice)
		}
		if test.version == "3.10.6" && strings.Contains(fix, remove) {
			t.Errorf("%q: without the line it is no better: %q", test.version, fix)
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

// A setting of a service this version does not know (from a newer release's
// results) is shown and not judged.
func TestUnknownService(t *testing.T) {
	report := &hostreport.Report{ServiceSettings: []servicereport.Setting{{Service: "Newer", Name: "ssl_ecdh_curve", Value: "prime256v1", File: "/x", Line: 2}}}
	if got := Restrictions(report); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
	if got := VersionsNamed(report.ServiceSettings[0]); !reflect.DeepEqual(got, []string{}) {
		t.Errorf("got %q", got)
	}
	if isBuiltIn(servicereport.Setting{Service: "nginx"}) {
		t.Error("a setting with no name is not something built in")
	}
}
