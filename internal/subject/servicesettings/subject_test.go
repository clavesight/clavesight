package servicesettings

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

func TestRestrictions(t *testing.T) {
	for _, test := range []struct {
		name, value string
		restricts   bool
	}{
		{"ssl_ecdh_curve", "X25519:prime256v1", true},
		{"ssl_ecdh_curve", "auto", false},
		{"ssl_ecdh_curve", "X25519MLKEM768:X25519", false},
		{"ssl_ecdh_curve", "?*X25519MLKEM768 / X25519", false},
		{"ssl_ecdh_curve", "DEFAULT:-X25519", false},
		{"ssl_ecdh_curve", "DEFAULT:-X25519MLKEM768", true},
		{"ssl_ecdh_curve", "DEFAULT:-?X25519MLKEM768:secp384r1", true},
		{"ssl_ecdh_curve", "DEFAULT:-X25519MLKEM768:SecP256r1MLKEM768", false},
		{"ssl_ecdh_curve", "-X25519MLKEM768:DEFAULT", false},
		{"ssl_ecdh_curve", "-X25519MLKEM768:X25519", true},
		{"ssl_ecdh_curve", "$curves", false},
		{"ssl_conf_command", "Groups secp384r1", true},
		{"sslopensslconfcmd", "Curves SecP256r1MLKEM768", false},
		{"sslopensslconfcmd", "MaxProtocol TLSv1.2", true},
		{"sslopensslconfcmd", "MinProtocol TLSv1.2", false},
		{"ssl_protocols", "TLSv1.2", true},
		{"ssl_protocols", "TLSv1.2 TLSv1.3", false},
		{"sslprotocol", "all -SSLv3", false},
		{"sslprotocol", "all -TLSv1.3", true},
		{"sslprotocol", "-all +TLSv1.2", true},
		{"sslprotocol", "tlsv1.3", false},
		{"sslciphersuite", "HIGH", false},
	} {
		// The names that start "ssl_" are nginx's here, the rest Apache's.
		service := "Apache"
		if strings.HasPrefix(test.name, "ssl_") {
			service = "nginx"
		}
		why, fix := "", ""
		setting := servicereport.Setting{Service: service, Name: test.name, Value: test.value}
		for _, r := range Restrictions(&hostreport.Report{ServiceSettings: []servicereport.Setting{setting}}) {
			why, fix = r.Why, r.Fix
		}
		if (why != "") != test.restricts || (why != "") != (fix != "") {
			t.Errorf("%s %s: why %q, fix %q", test.name, test.value, why, fix)
		}
	}
}

func write(t testing.TB, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRead(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/sbin/nginx", "")
	write(t, root, "/etc/nginx/nginx.conf", "server {\n  ssl_protocols TLSv1.2; ssl_ciphers HIGH;\n  # ssl_ecdh_curve x;\n  ssl_conf_command Options NoTicket;\n  ssl_conf_command Groups \"X25519\";\n}\n")
	// Apache's files are there, but Apache is not installed.
	write(t, root, "/etc/httpd/conf/httpd.conf", "SSLProtocol TLSv1.2\n")
	got := []string{}
	for _, s := range Read(root) {
		got = append(got, s.Name+" "+s.Value)
		if s.File != "/etc/nginx/nginx.conf" || s.Line == 0 {
			t.Errorf("%+v", s)
		}
	}
	want := []string{"ssl_protocols TLSv1.2", "ssl_ciphers HIGH", "ssl_conf_command Groups X25519"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// FreeBSD's Apache names included files from /usr/local, not from the folder
// of httpd.conf.
func TestReadFreeBSDApache(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/local/sbin/httpd", "")
	write(t, root, "/usr/local/etc/apache24/httpd.conf", "Include etc/apache24/Includes/*.conf\n")
	write(t, root, "/usr/local/etc/apache24/Includes/a.conf", "SSLProtocol TLSv1.2\n")
	if got := Read(root); len(got) != 1 || !strings.HasSuffix(got[0].File, "/Includes/a.conf") {
		t.Errorf("got %+v", got)
	}
}

// TestCommonVersion has the settings of a service's installations: one version
// is the service's, two are said with each setting.
func TestCommonVersion(t *testing.T) {
	for _, test := range []struct {
		versions []string
		want     string
	}{
		{nil, ""}, {[]string{"", ""}, ""}, {[]string{"", "16", "", "16"}, "16"}, {[]string{"16", "17"}, ""}, {[]string{"16", "17", "16"}, ""},
	} {
		settings := []servicereport.Setting{}
		for _, version := range test.versions {
			settings = append(settings, servicereport.Setting{Version: version})
		}
		if got := commonVersion(settings); got != test.want {
			t.Errorf("%q: %q, want %q", test.versions, got, test.want)
		}
	}
}
