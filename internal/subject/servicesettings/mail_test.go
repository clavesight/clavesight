package servicesettings

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// found is like summary, but judges each setting beside the others, as
// Postfix's need.
func found(root string) []string {
	report := &hostreport.Report{ServiceSettings: Read(root)}
	restricts := map[string]bool{}
	for _, r := range Restrictions(report) {
		restricts[Where(r.Setting)+r.Setting.Name+r.Setting.Value] = true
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
		if restricts[Where(s)+s.Name+s.Value] {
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
		{"one empty, before 3.10", "3.8.8", tlsOn + "tls_eecdh_auto_curves =\n", []string{"tls_eecdh_auto_curves " + bad}},
		{"new, by default", "3.11.7", tlsOn, []string{}},
		{"new, both empty", "3.11.7", tlsOn + "tls_eecdh_auto_curves =\n", []string{"tls_eecdh_auto_curves "}},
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
	if parts := (Subject{}).Stacks(&hostreport.Report{ServiceSettings: Read(root)}); len(parts) != 0 {
		t.Errorf("local only: got %+v", parts)
	}
}
