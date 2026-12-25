package servicesettings

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// found is like summary, but judges each setting beside the others.
func found(root string) []string {
	report := &hostreport.Report{ServiceSettings: read(root)}
	restricts := map[string]bool{}
	for _, r := range servicesettings.Restrictions(report) {
		restricts[servicesettings.Where(r.Setting)+r.Setting.Name+r.Setting.Value] = true
	}
	got := []string{}
	for _, s := range report.ServiceSettings {
		line := s.Name + " " + s.Value
		if s.Default {
			line += " default"
		}
		if s.LocalOnly {
			line += " local"
		}
		if restricts[servicesettings.Where(s)+s.Name+s.Value] {
			line += " restricts"
		}
		got = append(got, line)
	}
	return got
}

func TestPostfix(t *testing.T) {
	const tlsOn = "smtpd_tls_security_level = may\n"
	const bad = " restricts"
	oldDefault := "tls_eecdh_auto_curves " + postfixOldCurves + " default"
	for _, test := range []struct {
		name, version, config string
		want                  []string
	}{
		{"no TLS", "3.8.5", "inet_interfaces = all\n", []string{}},
		{"old, by default", "3.8.5", tlsOn, []string{oldDefault + bad}},
		{"old, local server only", "3.8.5", tlsOn + "inet_interfaces = loopback-only\n", []string{oldDefault + " local" + bad}},
		{"old, sending only", "3.8.5", "smtp_tls_security_level = may\ninet_interfaces = localhost\n", []string{oldDefault + bad}},
		{"old, ML-KEM named", "3.8.5", tlsOn + "tls_eecdh_auto_curves = X25519MLKEM768,\n\tprime256v1\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 prime256v1" + bad}},
		{"old, both empty but too early", "3.8.5", tlsOn + "tls_eecdh_auto_curves =\ntls_ffdhe_auto_groups =\n",
			[]string{"tls_eecdh_auto_curves " + bad, "tls_ffdhe_auto_groups "}},
		{"both empty", "3.8.8", tlsOn + "tls_eecdh_auto_curves =\ntls_ffdhe_auto_groups =\n",
			[]string{"tls_eecdh_auto_curves ", "tls_ffdhe_auto_groups "}},
		{"one empty, before 3.11", "3.8.8", tlsOn + "tls_eecdh_auto_curves =\n",
			[]string{"tls_eecdh_auto_curves ", "tls_ffdhe_auto_groups ffdhe2048 ffdhe3072 default" + bad}},
		{"one empty, before there was another", "3.7.13", tlsOn + "tls_eecdh_auto_curves =\n", []string{"tls_eecdh_auto_curves "}},
		{"3.10, by default", "3.10.6", tlsOn, []string{oldDefault + bad}},
		{"new, by default", "3.11.7", tlsOn, []string{}},
		{"new, both empty", "3.11.7", tlsOn + "tls_eecdh_auto_curves =\n", []string{"tls_eecdh_auto_curves "}},
		// What else decides whether anything classical is left is listed too.
		{"3.10, ML-KEM alone", "3.10.6", tlsOn + "smtp_tls_security_level = encrypt\ntls_eecdh_auto_curves = X25519MLKEM768\nsmtpd_tls_protocols = >=TLSv1.3\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768", "tls_ffdhe_auto_groups ffdhe2048 ffdhe3072 default", "smtpd_tls_protocols >=TLSv1.3",
				"smtp_tls_mandatory_protocols >=TLSv1 default"}},
		{"new, ML-KEM alone", "3.11.7", tlsOn + "tls_eecdh_auto_curves = X25519MLKEM768\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768", "tls_ffdhe_auto_groups  default", "smtpd_tls_protocols >=TLSv1 default"}},
		{"old, ML-KEM alone", "3.8.5", tlsOn + "tls_eecdh_auto_curves = X25519MLKEM768\n", []string{"tls_eecdh_auto_curves X25519MLKEM768" + bad}},
		{"new, classical", "3.11.7", tlsOn + "tls_eecdh_auto_curves = prime256v1\n",
			[]string{"tls_eecdh_auto_curves prime256v1" + bad}},
		{"new, TLS 1.3 capped", "3.11.7", tlsOn + "smtpd_tls_protocols = >=TLSv1.2, <=TLSv1.2\n",
			[]string{"smtpd_tls_protocols >=TLSv1.2 <=TLSv1.2" + bad}},
		{"new, mandatory not in force", "3.11.7", tlsOn + "smtpd_tls_mandatory_protocols = TLSv1.2\n", []string{}},
		{"new, mandatory", "3.11.7", "smtpd_tls_security_level = encrypt\nsmtpd_tls_mandatory_protocols = !TLSv1, !TLSv1.3\n",
			[]string{"smtpd_tls_mandatory_protocols !TLSv1 !TLSv1.3" + bad}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "/usr/libexec/postfix/master", "")
			write(t, root, "/usr/lib64/postfix/libpostfix-global.so", "mail_version\x00"+test.version+"\x00")
			write(t, root, "/etc/postfix/main.cf", test.config)
			if got := found(root); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

// Settings in master.cf, for one port. Each case was tried with Postfix 3.10.6.
func TestPostfixMaster(t *testing.T) {
	const good = "tls_eecdh_auto_curves = X25519MLKEM768 X25519\n"
	const usual = "smtp inet n - y - - smtpd\nqmgr unix n - n 300 1 qmgr\nsmtp unix - - y - - smtp\n"
	oldDefault := "tls_eecdh_auto_curves " + postfixOldCurves + " default"
	for name, test := range map[string]struct {
		main, master string
		want         []string
	}{
		"one port is not ready": {good + "smtpd_tls_security_level = may", usual + "submission inet n - y - - smtpd\n  -o tls_eecdh_auto_curves=prime256v1,X25519\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "tls_eecdh_auto_curves prime256v1 X25519 restricts"}},
		"TLS for one port only": {"smtpd_tls_security_level = none", usual + "submission inet n - y - - smtpd\n  -o smtpd_tls_security_level=may\n",
			[]string{oldDefault + " restricts"}},
		"TLS from the start, whatever the level": {good, usual + "465 inet n - y - - smtpd\n  -o smtpd_tls_wrappermode=yes -o smtpd_tls_security_level=none\n  -o smtpd_tls_mandatory_protocols=<=TLSv1.2 -o smtpd_tls_protocols=<=TLSv1.2\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "smtpd_tls_mandatory_protocols <=TLSv1.2 restricts"}},
		"every port has its own list": {"tls_eecdh_auto_curves = prime256v1\nsmtpd_tls_security_level = may", "smtp inet n - y - - smtpd\n -o { tls_eecdh_auto_curves = X25519MLKEM768 X25519 }\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519"}},
		"both lists empty for one port": {"smtpd_tls_security_level = may", "smtp inet n - y - - smtpd -o tls_eecdh_auto_curves= -o tls_ffdhe_auto_groups=\n",
			[]string{"tls_eecdh_auto_curves ", "tls_ffdhe_auto_groups "}},
		"one list empty for one port": {"smtpd_tls_security_level = may", "smtp inet n - y - - smtpd -o tls_eecdh_auto_curves=\n",
			[]string{"tls_eecdh_auto_curves ", "tls_ffdhe_auto_groups ffdhe2048 ffdhe3072 default restricts"}},
		"a port of this machine only": {good + "smtpd_tls_security_level = may", "127.0.0.1:10025 inet n - y - - smtpd -o tls_eecdh_auto_curves=prime256v1\n[::1]:10026 inet n - y - - smtpd\n",
			[]string{"tls_eecdh_auto_curves prime256v1 local restricts", "tls_eecdh_auto_curves X25519MLKEM768 X25519 local"}},
		"one way of sending": {good + "smtp_tls_security_level = may", usual + "relay unix - - y - - smtp\n  -o smtp_tls_protocols=!TLSv1.3\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "smtp_tls_protocols !TLSv1.3 restricts"}},
		"behind postscreen": {"smtpd_tls_security_level = may", "smtp inet n - y - 1 postscreen\nsmtpd pass - - y - - smtpd\n", []string{oldDefault + " restricts"}},
		"no TLS anywhere":   {good, usual, []string{}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/lib/postfix/sbin/master", "")
		write(t, root, "/usr/lib/postfix/libpostfix-global.so", "\x003.10.6\x00")
		write(t, root, "/etc/postfix/main.cf", test.main+"\n")
		write(t, root, "/etc/postfix/master.cf", test.master)
		if got := found(root); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, test.want)
		}
	}
}

// Postfix's own lists are read from its library, whatever its version says.
func TestPostfixDefaults(t *testing.T) {
	for _, test := range []struct{ library, version, curves, ffdhe string }{
		{"x\x00X25519 X448 prime256v1 \x00\x00ffdhe2048 ffdhe3072 \x00", "3.11.7", "X25519 X448 prime256v1", "ffdhe2048 ffdhe3072"},
		{"x\x00?X25519MLKEM768:DEFAULT\x00", "3.10.9", "?X25519MLKEM768:DEFAULT", ""},
		{"no list", "3.10.6", postfixOldCurves, postfixOldFFDHE},
		{"no list", "3.7.13", postfixOldCurves, ""},
		{"no list", "3.11.7", "", ""},
		{"no list", "", "", ""},
	} {
		root := t.TempDir()
		write(t, root, "/usr/lib/postfix/libpostfix-tls.so", test.library)
		if curves, ffdhe := postfixDefaults(root, test.version); curves != test.curves || ffdhe != test.ffdhe {
			t.Errorf("%q, %q: %q, %q", test.library, test.version, curves, ffdhe)
		}
	}
}

func TestDovecot(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/sbin/dovecot", "")
	write(t, root, "/etc/dovecot/dovecot.conf", "ssl = yes\n!include conf.d/*.conf\n")
	write(t, root, "/etc/dovecot/conf.d/10-ssl.conf", "ssl_min_protocol = TLSv1.2\nssl_curve_list = X25519MLKEM768\n")
	write(t, root, "/etc/dovecot/conf.d/99-local.conf", "ssl_curve_list = prime256v1:secp384r1\n")
	want := []string{"ssl_curve_list prime256v1:secp384r1 restricts", "ssl_min_protocol TLSv1.2"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	write(t, root, "/etc/dovecot/conf.d/99-local.conf", "listen = 127.0.0.1, ::1\nssl_curve_list =\n")
	want = []string{"ssl_min_protocol TLSv1.2 local"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	write(t, root, "/etc/dovecot/conf.d/99-local.conf", "ssl = no\n")
	if got := found(root); len(got) != 0 {
		t.Errorf("got %q with TLS off", got)
	}
}

func TestHAProxy(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/local/sbin/haproxy", "")
	const config = "/usr/local/etc/haproxy.conf"
	const global = "global\n ssl-default-bind-curves prime256v1\n ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13\n"
	write(t, root, config, global+"frontend web\n bind *:80\n")
	if got := found(root); len(got) != 0 {
		t.Errorf("got %q with no TLS bind", got)
	}

	write(t, root, config, global+"frontend web\n bind 127.0.0.1:9000 ssl crt /x.pem curves X25519MLKEM768:prime256v1\n"+
		" bind :8443 ssl crt /x.pem ssl-max-ver TLSv1.2\n")
	want := []string{
		"ssl-default-bind-curves prime256v1 restricts",
		"ssl-min-ver TLSv1.2",
		"no-tlsv13  restricts",
		"bind curves X25519MLKEM768:prime256v1 local",
		"bind ssl-max-ver TLSv1.2 restricts",
	}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	write(t, root, config, global+"frontend web\n bind [::1]:9000 ssl crt /x.pem\n")
	if parts := (servicesettings.Subject{}).Stacks(&hostreport.Report{ServiceSettings: read(root)}); len(parts) != 0 {
		t.Errorf("local only: got %+v", parts)
	}
}
