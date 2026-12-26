package serviceconf

import (
	"slices"
	"testing"
)

// What SUSE's start script gives Apache (its files are from openSUSE Leap 16.0, shortened).
func TestSUSEApache(t *testing.T) {
	t.Parallel()
	const (
		unit    = "[Service]\nExecStart=/usr/sbin/start_apache2 -DSYSTEMD -DFOREGROUND -k start\n"
		modules = "APACHE_MODULES=\"alias ssl php8\"\n"
	)
	text := ""
	for _, part := range []string{"IfDefine SSL", "IfDefine !SYSCONFIG", "IfDefine SYSTEMD", "IfDefine EXTENDED_STATUS", "IfModule mod_ssl.c", "IfModule mod_dav.c", "IfModule mod_php8.c"} {
		tag := part[:8]
		text += "<" + part + ">\nK" + map[string]string{"IfDefine SSL": "1", "IfDefine !SYSCONFIG": "2", "IfDefine SYSTEMD": "3", "IfDefine EXTENDED_STATUS": "4",
			"IfModule mod_ssl.c": "5", "IfModule mod_dav.c": "6", "IfModule mod_php8.c": "7"}[part] + " a\n</" + tag + ">\n"
	}
	all := []string{"k1", "k2", "k3", "k4", "k5", "k6", "k7"}
	for name, test := range map[string]struct {
		options string
		more    map[string]string
		want    []string
	}{
		"as installed":      {modules + "APACHE_SERVER_FLAGS=\"\"\nAPACHE_EXTENDED_STATUS=\"off\"\n", nil, []string{"k3", "k5", "k7"}}, // php8's file is not there
		"SSL on":            {modules + "APACHE_SERVER_FLAGS=\"SSL\"\n", nil, []string{"k1", "k3", "k5", "k7"}},
		"SSL on, with -D":   {modules + "APACHE_SERVER_FLAGS=\"-D SSL\"\n", nil, []string{"k1", "k3", "k5", "k7"}},
		"SSL on, joined":    {modules + "APACHE_SERVER_FLAGS=\"-DSSL\"\n", nil, []string{"k1", "k3", "k5", "k7"}},
		"status":            {modules + "APACHE_EXTENDED_STATUS=\"on\"\n", nil, []string{"k3", "k4", "k5", "k7"}},
		"no TLS module":     {"APACHE_MODULES=\"alias\"\n", nil, []string{"k3"}},
		"included at start": {modules, map[string]string{suseApacheInclude: "Include /etc/apache2/mine.conf\n", "/etc/apache2/mine.conf": "K8 a\n"}, []string{"k3", "k5", "k7", "k8"}},

		// What cannot be told counts.
		"worked out":           {modules + "APACHE_SERVER_FLAGS=\"$X\"\n", nil, all},
		"over several lines":   {"APACHE_MODULES=\"alias\nssl\"\n", nil, all},
		"other files":          {modules + "APACHE_HTTPD_CONF=/srv/httpd.conf\n", nil, all},
		"no options file":      {"", nil, all},
		"started another way":  {modules, map[string]string{"/etc/systemd/system/apache2.service.d/a.conf": "[Service]\nExecStart=\n"}, all},
		"a program not known":  {modules, map[string]string{"/usr/sbin/httpd": ""}, []string{"k3", "k5", "k6", "k7"}},
		"options too large":    {modules + string(make([]byte, maxFile)), nil, all},
		"no systemd (not run)": {modules, map[string]string{booted: "none"}, all},
	} {
		files := map[string]string{booted: "", units + "apache2.service": unit, suseApacheMain: text, "/usr/sbin/httpd": "\x7fELF mod_so.c",
			"/usr/lib64/apache2-prefork/mod_ssl.so": "x", "/usr/lib64/apache2/mod_alias.so": "x"}
		if test.options != "" {
			files[suseApacheOptions] = test.options
		}
		for path, text := range test.more {
			files[path] = text
		}
		if files[booted] != "" {
			delete(files, booted)
		}
		if got := keptWords(t, Apache, files); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
