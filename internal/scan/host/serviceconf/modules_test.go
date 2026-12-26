package serviceconf

import (
	"slices"
	"testing"
)

// Each was tried on the real servers with "-t" and a word that they do not know (2026-12-26).
func TestModules(t *testing.T) {
	t.Parallel()
	const (
		httpd = "/etc/httpd/conf/httpd.conf"
		mpm   = "LoadModule mpm_event_module modules/mod_mpm_event.so\n"
		ssl   = "LoadModule ssl_module modules/mod_ssl.so\n"
		tls   = "LoadModule mod_tls.c\n"
		ftpd  = "/etc/proftpd.conf"
	)
	kept, none := []string{"kept"}, []string{}
	part := func(module string) string { return "<IfModule " + module + ">\nKept a\n</IfModule>\n" }
	programs := map[string]string{"/usr/sbin/httpd": "\x7fELF core.c\x00mod_so.c\x00", "/usr/sbin/proftpd": "\x7fELF mod_tls.c mod_core.c"}
	for name, test := range map[string]struct {
		layout Layout
		file   string
		text   string
		more   map[string]string
		want   []string
	}{
		"not loaded":            {Apache, httpd, mpm + part("mod_ssl.c"), nil, none},
		"not loaded, by module": {Apache, httpd, mpm + part("ssl_module"), nil, none},
		"loaded":                {Apache, httpd, mpm + ssl + part("mod_ssl.c"), nil, kept},
		"loaded, by module":     {Apache, httpd, mpm + ssl + part("ssl_module"), nil, kept},
		"in quotes":             {Apache, httpd, mpm + ssl + part(`"mod_ssl.c"`), nil, kept},
		"loaded after":          {Apache, httpd, mpm + part("mod_ssl.c") + ssl, nil, none},
		"not, not loaded":       {Apache, httpd, mpm + part("!mod_ssl.c"), nil, kept},
		"not, loaded":           {Apache, httpd, mpm + ssl + part("!ssl_module"), nil, none},
		"built in":              {Apache, httpd, mpm + part("mod_so.c") + part("so_module"), nil, []string{"kept", "kept"}},
		"by its file's name":    {Apache, httpd, mpm + "LoadModule a_module modules/mod_ssl.so\n" + part("mod_ssl.c"), nil, kept},
		"loaded in a file":      {Apache, httpd, mpm + "Include /etc/m/*.load\n" + part("mod_ssl.c"), map[string]string{"/etc/m/ssl.load": ssl}, kept},
		"a file not there":      {Apache, httpd, mpm + "IncludeOptional /etc/m/ssl.load\n" + part("mod_ssl.c"), nil, none},
		"loaded where off":      {Apache, httpd, mpm + "<IfModule mod_a.c>\n" + ssl + "</IfModule>\n" + part("mod_ssl.c"), nil, none},
		"one in another":        {Apache, httpd, mpm + "<IfModule mod_ssl.c>\n" + part("mod_so.c") + "</IfModule>\n" + part("mod_so.c"), nil, kept},

		// What is not certain counts.
		"loaded on a condition":    {Apache, httpd, mpm + "<IfFile /x>\n" + ssl + "</IfFile>\n" + part("mod_ssl.c") + part("!mod_ssl.c"), nil, []string{"kept", "kept"}},
		"loaded from elsewhere":    {Apache, httpd, part("mod_ssl.c"), nil, kept},
		"a file with a variable":   {Apache, httpd, mpm + "Include ${X}/ssl.load\n" + part("mod_ssl.c"), nil, kept},
		"a file that is too large": {Apache, httpd, mpm + "Include /etc/big.conf\n" + part("mod_ssl.c"), map[string]string{"/etc/big.conf": string(make([]byte, maxFile+1))}, kept},
		"another form":             {Apache, httpd, mpm + part("sapi_apache2.c"), nil, kept},
		"a variable":               {Apache, httpd, mpm + part("mod_${X}.c"), nil, kept},
		"a load not understood":    {Apache, httpd, mpm + "LoadModule ${X}\n" + part("mod_ssl.c"), nil, kept},
		"no program":               {Apache, "/etc/apache2/apache2.conf", mpm + part("mod_ssl.c"), map[string]string{"/usr/sbin/httpd": ""}, kept},

		"Apache's image":            {Apache, "/usr/local/apache2/conf/httpd.conf", mpm + part("mod_ssl.c"), map[string]string{"/usr/local/apache2/bin/httpd": "mod_so.c"}, none},
		"ProFTPD, not loaded":       {ProFTPD, ftpd, part("mod_tls.c"), nil, none},
		"ProFTPD, loaded":           {ProFTPD, ftpd, tls + part("mod_tls.c"), nil, kept},
		"ProFTPD, loaded after":     {ProFTPD, ftpd, part("mod_tls.c") + tls, nil, none},
		"ProFTPD, built in":         {ProFTPD, ftpd, part("mod_tls.c"), map[string]string{"/usr/sbin/proftpd": "mod_tls.c mod_tls/2.9.2"}, kept},
		"ProFTPD, another built in": {ProFTPD, ftpd, part("mod_core.c"), nil, kept},
		"ProFTPD, an Apache name":   {ProFTPD, ftpd, part("tls_module"), nil, kept},
	} {
		files := map[string]string{test.file: test.text}
		for _, more := range []map[string]string{programs, test.more} {
			for path, text := range more {
				files[path] = text
			}
		}
		if got := keptWords(t, test.layout, files); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
