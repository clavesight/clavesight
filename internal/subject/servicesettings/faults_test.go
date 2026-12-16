package servicesettings

// Cases that were once answered wrongly.

import (
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

func expect(t *testing.T, name string, files map[string]string, want ...string) {
	t.Helper()
	root := t.TempDir()
	for path, text := range files {
		write(t, root, path, text)
	}
	if want == nil {
		want = []string{}
	}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %q\nwant %q", name, got, want)
	}
}

func TestMySQLSkipNetworkingOff(t *testing.T) {
	for value, want := range map[string]string{
		"skip_networking = OFF": "tls-version TLSv1.2 restricts",
		"skip-networking":       "tls-version TLSv1.2 local restricts",
		"skip_networking=1":     "tls-version TLSv1.2 local restricts",
	} {
		expect(t, value, map[string]string{"/usr/sbin/mariadbd": "",
			"/etc/my.cnf": "[mysqld]\n" + value + "\ntls-version = TLSv1.2\n"},
			strings.Replace(want, "tls-version", "tls_version", 1))
	}
}

func TestHAProxyForcedVersion(t *testing.T) {
	expect(t, "force-tlsv12", map[string]string{"/usr/sbin/haproxy": "",
		"/etc/haproxy/haproxy.cfg": "frontend w\n bind :443 ssl crt /x force-tlsv12\n"},
		"bind force-tlsv12  restricts")
}

func TestDovecotBlocks(t *testing.T) {
	const config = "/etc/dovecot/dovecot.conf"
	program := "/usr/sbin/dovecot"
	expect(t, "TLS off for one network", map[string]string{program: "",
		config: "ssl = yes\nssl_curve_list = prime256v1\nremote 10.0.0.0/8 {\n  ssl = no\n}\n"},
		"ssl_curve_list prime256v1 restricts")
	expect(t, "a block does not hide the general setting", map[string]string{program: "",
		config: "ssl_curve_list = prime256v1\nlocal_name a.example {\n  ssl_curve_list = X25519MLKEM768\n}\n"},
		"ssl_curve_list prime256v1 restricts", "ssl_curve_list X25519MLKEM768")
}

func TestPostgreSQL18OldName(t *testing.T) {
	const data = "/var/lib/pgsql/data/"
	files := func(settings string) map[string]string {
		return map[string]string{"/usr/bin/postgres": "", data + "PG_VERSION": "18",
			data + "postgresql.conf": "ssl=on\nlisten_addresses='*'\n" + settings}
	}
	expect(t, "old name", files("ssl_ecdh_curve='X25519MLKEM768'\n"), "ssl_ecdh_curve X25519MLKEM768")
	expect(t, "old name, classical", files("ssl_ecdh_curve='prime256v1'\n"), "ssl_ecdh_curve prime256v1 restricts")
	expect(t, "the last counts", files("ssl_ecdh_curve='prime256v1'\nssl_groups='X25519MLKEM768'\n"),
		"ssl_groups X25519MLKEM768")
}

func TestNginxOldDefault(t *testing.T) {
	files := func(version, os, extra string) map[string]string {
		return map[string]string{"/usr/sbin/nginx": "x nginx/" + version + "\x00", "/etc/os-release": os,
			"/etc/nginx/nginx.conf": "server {\n ssl_certificate /x;\n" + extra + "}\n"}
	}
	old := "ssl_protocols " + nginxOldVersions + " default restricts"
	expect(t, "Debian, old", files("1.22.1", "ID=debian\n", ""), old)
	expect(t, "new", files("1.26.3", "ID=debian\n", ""))
	expect(t, "Red Hat family", files("1.20.1", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n", ""))
	expect(t, "line written", files("1.22.1", "ID=debian\n", " ssl_protocols TLSv1.3;\n"), "ssl_protocols TLSv1.3")
}

// This test program stands for one not built with GnuTLS; a program that is
// cannot be made here, so usesGnuTLS is checked against the machine's own
// where there is one.
func TestGnuTLSBuild(t *testing.T) {
	if usesGnuTLS("", []string{os.Args[0]}) {
		t.Error("the test program is not built with GnuTLS")
	}
	const exim = "/usr/sbin/exim4"
	if _, err := os.Stat(exim); runtime.GOOS == "linux" && err == nil {
		t.Logf("%s uses GnuTLS: %v", exim, usesGnuTLS("", []string{exim}))
	}
}

// No fix may tell someone to add an ML-KEM name without saying what it needs:
// an older library does not know it, and some servers then do not start.
func TestAdviceSaysWhatItNeeds(t *testing.T) {
	for _, s := range services {
		for _, setting := range everyKind() {
			setting.Service = s.names[0]
			_, fix := s.restriction(setting, nil)
			if strings.Contains(fix, "MLKEM") && !strings.Contains(fix, "3.5") {
				t.Errorf("%s %s: %q", setting.Service, setting.Name, fix)
			}
		}
	}
}

// everyKind is a setting of each name that can restrict, with a value that
// does.
func everyKind() []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	for _, name := range []string{"ssl_ecdh_curve", "ssl_groups", "ssl_curve_list", "tlsecdhcurve", "tlsecname",
		"olctlsecname", "ssl-default-bind-curves", "bind curves", postfixCurves} {
		for _, version := range []string{"", "3.8.5", "3.8.8", "3.11.0", "16", "18"} {
			found = append(found, hostreport.ServiceSetting{Name: name, Value: "prime256v1", Version: version})
		}
	}
	for _, command := range []string{"ssl_conf_command", "sslopensslconfcmd"} {
		found = append(found, hostreport.ServiceSetting{Name: command, Value: "Groups prime256v1"})
	}
	return found
}

// A restriction is marked as needing newer software exactly when its advice
// is to get newer software.
func TestNeedsUpgradeAgreesWithAdvice(t *testing.T) {
	settings := []hostreport.ServiceSetting{
		{Service: "MySQL", Name: builtInGroups, Value: "P-256", Version: "8.4.13"},
		{Service: "MySQL", Name: "tls_version", Value: "TLSv1.2", Version: "8.4.13"},
	}
	for _, version := range []string{"", "16", "18"} {
		settings = append(settings,
			hostreport.ServiceSetting{Service: "PostgreSQL", Name: "ssl_ecdh_curve", Value: "prime256v1", Version: version},
			hostreport.ServiceSetting{Service: "PostgreSQL", Name: "ssl_groups", Value: "prime256v1", Version: version})
	}
	for _, version := range []string{"", "3.5.1", "3.8.5", "3.8.8", "3.10.1"} {
		for _, value := range []string{"", "prime256v1"} {
			settings = append(settings, hostreport.ServiceSetting{Service: "Postfix", Name: postfixCurves, Value: value, Version: version})
		}
	}
	upgrades := 0
	for _, s := range settings {
		for _, r := range Restrictions(&hostreport.Report{ServiceSettings: []hostreport.ServiceSetting{s}}) {
			advised := strings.HasPrefix(r.Fix, "upgrade") || strings.HasPrefix(r.Fix, "use a release")
			if r.NeedsUpgrade != advised {
				t.Errorf("%s %s %s %q: NeedsUpgrade %v, advice %q", s.Service, s.Version, s.Name, s.Value, r.NeedsUpgrade, r.Fix)
			}
			if r.NeedsUpgrade {
				upgrades++
			}
		}
	}
	if upgrades < 3 {
		t.Errorf("only %d of the settings need newer software: the test no longer covers them", upgrades)
	}
}
