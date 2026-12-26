package servicesettings

import (
	"reflect"
	"slices"
	"strings"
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
				"smtp_tls_mandatory_protocols >=TLSv1 default", "smtp_tls_mandatory_ciphers medium default"}},
		{"new, ML-KEM alone", "3.11.7", tlsOn + "tls_eecdh_auto_curves = X25519MLKEM768\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768", "tls_ffdhe_auto_groups  default", "smtpd_tls_protocols >=TLSv1 default", "smtpd_tls_ciphers medium default"}},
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
		// lmtp and "$name" were tried with 3.8.5, and tlsproxy with 3.11.7.
		"lmtp, not smtp's settings": {good + "lmtp_tls_security_level = may\nsmtp_tls_protocols = TLSv1.2\nlmtp_tls_protocols = !TLSv1.3", usual + "lmtp unix - - y - - lmtp\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "lmtp_tls_protocols !TLSv1.3 restricts"}},
		"the values of other settings": {good + "smtp_tls_security_level = $level\nlevel = may\nold = <=TLSv1.2\nsmtp_tls_protocols = ${versions}\nversions = >=TLSv1.1, $(old)", usual,
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "smtp_tls_protocols >=TLSv1.1 <=TLSv1.2 restricts"}},
		"another setting's value for one port": {good + "smtpd_tls_security_level = may\nmua = TLSv1.2", "587 inet n - y - - smtpd -o smtpd_tls_protocols=$mua\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "smtpd_tls_protocols TLSv1.2 restricts"}},
		"a value that is not known, and one of itself": {good + "smtp_tls_security_level = may\nsmtp_tls_protocols = $other\ntls_high_cipherlist = $tls_high_cipherlist $tls_high_cipherlist\nsmtp_tls_ciphers = high", usual,
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "smtp_tls_protocols $other", "smtp_tls_ciphers high", "tls_high_cipherlist $tls_high_cipherlist $tls_high_cipherlist"}},
		"tlsproxy's own versions": {good + "smtpd_tls_security_level = may\ntlsproxy_tls_protocols = TLSv1.2", "smtp inet n - y - 1 postscreen\nsmtpd pass - - y - - smtpd\ntlsproxy unix - - y - 0 tlsproxy\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "tlsproxy_tls_protocols TLSv1.2 restricts"}},
		"tlsproxy's own level": {good + "smtpd_tls_security_level = may\ntlsproxy_tls_security_level = encrypt\nsmtpd_tls_mandatory_protocols = TLSv1.2", "smtp inet n - y - 1 postscreen\nsmtpd pass - - y - - smtpd\ntlsproxy unix - - y - 0 tlsproxy\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519", "smtpd_tls_mandatory_protocols TLSv1.2 restricts"}},
		"tlsproxy without postscreen": {good + "smtpd_tls_security_level = may\ntlsproxy_tls_protocols = TLSv1.2", "smtp inet n - y - - smtpd\ntlsproxy unix - - y - 0 tlsproxy\n",
			[]string{"tls_eecdh_auto_curves X25519MLKEM768 X25519"}},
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

// Which lists of cipher suites Postfix makes from its settings, as 3.10.6 answered.
func TestPostfixCiphers(t *testing.T) {
	const high, medium = "aNULL:-aNULL:HIGH:!3DES:@STRENGTH", "aNULL:-aNULL:HIGH:MEDIUM:!3DES:+RC4:@STRENGTH"
	const may, encrypt = "smtpd_tls_security_level = may\n", "smtpd_tls_security_level = encrypt\n"
	for name, test := range map[string]struct {
		config string
		want   []string // the settings, with their lists
	}{
		"nothing set":        {may, []string{}},
		"left out":           {may + "smtpd_tls_exclude_ciphers = kRSA, DHE:MD5\n", []string{"smtpd_tls_exclude_ciphers [" + medium + ":!kRSA:!DHE:!MD5:@SECLEVEL=0]"}},
		"a grade":            {may + "smtpd_tls_ciphers = high\n", []string{"smtpd_tls_ciphers [" + high + ":@SECLEVEL=0]"}},
		"a weak grade":       {may + "smtpd_tls_ciphers = low\n", []string{"smtpd_tls_ciphers [" + medium + ":@SECLEVEL=0]"}},
		"no such grade":      {may + "smtpd_tls_ciphers = best\n", []string{"smtpd_tls_ciphers []"}},
		"both":               {may + "smtpd_tls_ciphers = high\nsmtpd_tls_exclude_ciphers = kRSA\n", []string{"smtpd_tls_exclude_ciphers [" + high + ":!kRSA:@SECLEVEL=0]", "smtpd_tls_ciphers"}},
		"its own list":       {may + "tls_medium_cipherlist = ECDHE+AESGCM\n", []string{"tls_medium_cipherlist [ECDHE+AESGCM:@SECLEVEL=0]"}},
		"a level of its own": {may + "tls_medium_cipherlist = ALL:@SECLEVEL=2\n", []string{"tls_medium_cipherlist [ALL:@SECLEVEL=2]"}},
		"a list not used":    {may + "tls_high_cipherlist = ECDHE+AESGCM\n", []string{}},
		"for must alone":     {may + "smtpd_tls_mandatory_ciphers = high\nsmtpd_tls_mandatory_exclude_ciphers = kRSA\n", []string{}},
		"must": {encrypt + "smtpd_tls_ciphers = medium\nsmtpd_tls_mandatory_ciphers = high\nsmtpd_tls_mandatory_exclude_ciphers = kRSA\nsmtpd_tls_exclude_ciphers = DHE\n",
			[]string{"smtpd_tls_mandatory_exclude_ciphers [" + high + ":!kRSA:!DHE:@SECLEVEL=0]", "smtpd_tls_exclude_ciphers", "smtpd_tls_mandatory_ciphers"}},
		"a sign":           {may + "smtpd_tls_exclude_ciphers = !kRSA\n", []string{"smtpd_tls_exclude_ciphers"}}, // it then takes no TLS
		"a variable":       {may + "smtpd_tls_exclude_ciphers = $x\n", []string{"smtpd_tls_exclude_ciphers [" + medium + ":!$x:@SECLEVEL=0]"}},
		"client proves it": {may + "smtpd_tls_ask_ccert = yes\nsmtpd_tls_ciphers = high\n", []string{"smtpd_tls_ciphers [" + high + ":!aNULL]"}},
		"server proves it": {"smtp_tls_security_level = verify\nsmtp_tls_mandatory_ciphers = high\n", []string{"smtp_tls_mandatory_ciphers [" + high + ":!aNULL]"}},
		"TLS 1.3 alone":    {may + "smtpd_tls_protocols = >=TLSv1.3\nsmtpd_tls_ciphers = high\n", []string{"smtpd_tls_protocols"}},
		"sends and takes": {may + "smtp_tls_security_level = may\ntls_medium_cipherlist = ECDHE+AESGCM\nsmtp_tls_ciphers = medium\n",
			[]string{"tls_medium_cipherlist [ECDHE+AESGCM:@SECLEVEL=0]", "smtp_tls_ciphers [ECDHE+AESGCM:@SECLEVEL=0]"}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/libexec/postfix/master", "")
		write(t, root, "/usr/lib64/postfix/libpostfix-global.so", "\x003.11.7\x00")
		write(t, root, "/usr/lib64/postfix/libpostfix-tls.so", "\x00"+high+"\x00"+medium+"\x00?X25519MLKEM768:DEFAULT\x00")
		write(t, root, "/etc/postfix/main.cf", test.config)
		got := []string{}
		for _, s := range read(root) {
			line := s.Name
			if len(s.CipherLists) > 0 {
				line += " [" + strings.Join(s.CipherLists, " | ") + "]"
			}
			got = append(got, line)
		}
		if !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, test.want)
		}
	}
	// Two ports with one exclusion and two grades: the setting has both lists.
	root := t.TempDir()
	write(t, root, "/usr/libexec/postfix/master", "")
	write(t, root, "/usr/lib64/postfix/libpostfix-global.so", "\x003.11.7\x00")
	write(t, root, "/usr/lib64/postfix/libpostfix-tls.so", "\x00"+high+"\x00"+medium+"\x00")
	write(t, root, "/etc/postfix/main.cf", may+"smtpd_tls_exclude_ciphers = kRSA\n")
	write(t, root, "/etc/postfix/master.cf", "smtp inet n - n - - smtpd\nsubmission inet n - n - - smtpd\n  -o smtpd_tls_ciphers=high\n")
	if got := read(root); len(got) != 2 || !reflect.DeepEqual(got[0].CipherLists, []string{medium + ":!kRSA:@SECLEVEL=0", high + ":!kRSA:@SECLEVEL=0"}) {
		t.Errorf("two ports: %+v", got)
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

// Tables of destinations. The levels were tried with 3.8.5.
func TestPostfixPolicies(t *testing.T) {
	const list = "tls_eecdh_auto_curves = X25519MLKEM768 X25519\n"
	const curves = "tls_eecdh_auto_curves X25519MLKEM768 X25519"
	for name, test := range map[string]struct {
		main, table string
		want        []string
	}{
		"its own versions": {"smtp_tls_security_level = may\nsmtp_tls_policy_maps = hash:/etc/postfix/policy", "# old\nexample.com  may protocols=!TLSv1.3 ciphers=high\nexample.net none protocols=TLSv1.2\n",
			[]string{curves, "protocols !TLSv1.3 restricts", "ciphers high"}},
		"continued, with commas, in a second table": {"smtp_tls_policy_maps = mysql:/etc/postfix/sql.cf, texthash:/etc/postfix/policy", "example.com\n\tencrypt,\n# between\n  protocols=TLSv1.2:TLSv1.1\n",
			[]string{curves, "protocols TLSv1.2:TLSv1.1 restricts"}},
		"the versions of its level": {"smtp_tls_security_level = none\nsmtp_tls_mandatory_protocols = TLSv1.2\nsmtp_tls_protocols = TLSv1.1\nsmtp_tls_policy_maps = hash:/etc/postfix/policy", "example.com encrypt\n",
			[]string{curves, "smtp_tls_mandatory_protocols TLSv1.2 restricts"}},
		"written in main.cf": {"smtp_tls_policy_maps = inline:{ {example.com = encrypt protocols=TLSv1.2}, example.net=none } hash:/etc/postfix/policy", "example.org may protocols=<=TLSv1.1\n",
			[]string{curves, "protocols TLSv1.2 restricts", "protocols <=TLSv1.1 restricts"}},
		"lmtp's":              {"lmtp_tls_policy_maps = hash:/etc/postfix/policy", "example.com encrypt protocols=TLSv1.2\n", []string{curves, "protocols TLSv1.2 restricts"}},
		"no TLS for any":      {"smtp_tls_policy_maps = hash:/etc/postfix/policy", "example.com none\n", []string{}},
		"a table not there":   {"smtp_tls_policy_maps = hash:/etc/postfix/missing", "", []string{}},
		"a table not written": {"smtp_tls_policy_maps = inline:{ {example.com = encrypt", "", []string{}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/lib/postfix/sbin/master", "")
		write(t, root, "/usr/lib/postfix/libpostfix-global.so", "\x003.10.6\x00")
		write(t, root, "/etc/postfix/main.cf", list+test.main+"\n")
		write(t, root, "/etc/postfix/policy", test.table)
		if got := found(root); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, test.want)
		}
	}
}

// A destination's own suites, tried with 3.10.13.
func TestPostfixPolicySuites(t *testing.T) {
	const high, medium = "aNULL:-aNULL:HIGH:@STRENGTH", "aNULL:-aNULL:HIGH:MEDIUM:+RC4:@STRENGTH"
	const main = "smtp_tls_security_level = encrypt\nsmtp_tls_mandatory_exclude_ciphers = AES256\nsmtp_tls_exclude_ciphers = CAMELLIA\nsmtp_tls_policy_maps = hash:/etc/postfix/policy\n"
	for policy, want := range map[string][]string{
		"encrypt ciphers=high":                   {"ciphers " + high + ":!AES256:!CAMELLIA:@SECLEVEL=0"},
		"encrypt exclude=ARIA:SEED":              {"exclude " + medium + ":!ARIA:!SEED:@SECLEVEL=0"},
		"encrypt ciphers=high exclude=ARIA":      {"exclude " + high + ":!ARIA:@SECLEVEL=0", "ciphers "},
		"verify exclude=ARIA":                    {"exclude " + medium + ":!ARIA:!aNULL"},
		"may ciphers=high":                       {"ciphers " + high + ":!CAMELLIA:@SECLEVEL=0"},
		"encrypt protocols=TLSv1.2":              {"protocols "},
		"encrypt protocols=TLSv1.3 ciphers=high": {"protocols "},
		"none ciphers=high":                      {},
	} {
		root := t.TempDir()
		write(t, root, "/usr/libexec/postfix/master", "")
		write(t, root, "/usr/lib64/postfix/libpostfix-global.so", "\x003.10.6\x00")
		write(t, root, "/usr/lib64/postfix/libpostfix-tls.so", "\x00?X25519MLKEM768:DEFAULT\x00"+high+"\x00"+medium+"\x00")
		write(t, root, "/etc/postfix/main.cf", main)
		write(t, root, "/etc/postfix/policy", "example.com "+policy+"\n")
		got := []string{}
		for _, s := range read(root) {
			if s.File == "/etc/postfix/policy" || slices.ContainsFunc(s.CipherLists, func(list string) bool { return !strings.Contains(list, "AES256") }) {
				lists := slices.DeleteFunc(slices.Clone(s.CipherLists), func(list string) bool { return s.File != "/etc/postfix/policy" && strings.Contains(list, "AES256") })
				got = append(got, s.Name+" "+strings.Join(lists, "|"))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\ngot  %q\nwant %q", policy, got, want)
		}
	}
}
