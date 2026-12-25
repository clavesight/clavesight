package servicesettings

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// used gives each setting with its ports, or why it has no effect.
func used(settings []servicereport.Setting) []string {
	got := []string{}
	for _, s := range settings {
		text := s.Value
		if s.Default {
			text = "default"
		}
		switch {
		case s.Unused != "":
			text += ": " + s.Unused
		case len(s.Ports) == 0:
			text += ": not known"
		default:
			text += ":" + strings.Trim(fmt.Sprint(s.Ports), "[]")
		}
		if s.LocalOnly {
			text += " local"
		}
		got = append(got, text)
	}
	return got
}

// Each case but those marked so was seen with the real program (webserver.go says
// which), by connecting to both sites.
func TestNginxPorts(t *testing.T) {
	t.Parallel()
	const old, before, current = "nginx/1.22.1\x00", "nginx/1.28.0\x00", "nginx/1.31.11\x00"
	const a, b = "server { listen 443 ssl; server_name a.test; ", "server { listen 443 ssl; server_name b.test; "
	const curve, other = "ssl_ecdh_curve P-256;", "ssl_ecdh_curve X25519;"
	for name, test := range map[string]struct {
		version, http string
		want          []string
	}{
		"groups, first site":           {current, a + curve + "}" + b + "}", []string{"P-256:443"}},
		"groups, second site":          {current, a + "}" + b + curve + "}", []string{"P-256: another site decides"}},
		"second marked as the first":   {current, a + curve + "} server { listen 443 ssl default_server; }", []string{"P-256: another site decides"}},
		"another address":              {current, a + curve + "} server { listen 127.0.0.1:443 ssl; " + other + "}", []string{"P-256:443", "X25519:443 local"}},
		"two ways to write an address": {current, "server { listen 0.0.0.0:443 ssl; " + curve + "}" + b + other + "}", []string{"P-256:443", "X25519: another site decides"}},
		"ssl on the other's line":      {current, "server { listen 443; " + curve + "}" + b + "}", []string{"P-256:443"}},
		"another port":                 {current, a + "} server { listen 8443 ssl; listen 443 ssl; " + curve + "}", []string{"P-256:8443"}},
		"for all, and replaced":        {current, curve + a + other + "}" + b + "}", []string{"P-256: replaced", "X25519:443"}},
		"for all, replaced too late":   {current, curve + a + "}" + b + other + "}", []string{"P-256:443", "X25519: another site decides"}},
		"a site without TLS":           {current, a + "} server { listen 80; " + curve + "}", []string{"P-256: no TLS"}},

		"the command wins":            {current, a + curve + "ssl_conf_command Groups X25519; }", []string{"P-256: replaced", "Groups X25519:443"}},
		"any command replaces all":    {current, "ssl_conf_command Groups P-256;" + a + "ssl_conf_command MinProtocol TLSv1.2; }", []string{"Groups P-256: replaced", "MinProtocol TLSv1.2:443"}},
		"highest version, first":      {current, a + "ssl_conf_command MaxProtocol TLSv1.2; }" + b + "}", []string{"MaxProtocol TLSv1.2:443"}},
		"highest version, second":     {current, a + "}" + b + "ssl_conf_command MaxProtocol TLSv1.2; }", []string{"MaxProtocol TLSv1.2: another site decides"}},
		"versions, second":            {current, a + "}" + b + "ssl_protocols TLSv1.2; }", []string{"TLSv1.2:443"}},
		"versions, second, before":    {before, a + "}" + b + "ssl_protocols TLSv1.2; }", []string{"TLSv1.2: another site decides"}},
		"versions, unknown nginx":     {"", a + "}" + b + "ssl_protocols TLSv1.2; }", []string{"TLSv1.2:443"}},
		"no versions in an old one":   {old, a + "}" + b + "ssl_protocols TLSv1.3; }", []string{"TLSv1.3: another site decides", "default:443"}},
		"versions for one of two":     {old, a + "ssl_protocols TLSv1.3; } server { listen 127.0.0.1:8443 ssl; }", []string{"TLSv1.3:443", "default:8443 local"}},
		"versions for all in old one": {old, "ssl_protocols TLSv1.3;" + a + "}", []string{"TLSv1.3:443"}},

		// Not tried: these are left to count.
		"a socket file":   {current, "server { listen unix:/x ssl; " + curve + "}", []string{"P-256: not known"}},
		"no sites at all": {current, curve, []string{"P-256: not known"}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/sbin/nginx", test.version)
		write(t, root, "/etc/nginx/nginx.conf", "events { }\nhttp { "+test.http+" }\n")
		if got := used(read(root)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

// The stream and mail sections of nginx have settings and servers of their own. Seen with
// nginx 1.27 and 1.29, but for those marked so.
func TestNginxSections(t *testing.T) {
	t.Parallel()
	const web = "http { server { listen 443 ssl; } }\n"
	const curve, other, server = "ssl_ecdh_curve P-256;", "ssl_ecdh_curve X25519;", " server { listen 993 ssl; "
	for name, test := range map[string]struct {
		config string
		want   []string
	}{
		"for all of the stream section": {web + "stream { " + curve + server + "} }", []string{"P-256:993"}},
		"replaced there":                {web + "stream { " + curve + server + other + "} }", []string{"P-256: replaced", "X25519:993"}},
		"the web sites' are not its":    {"http { " + curve + " server { listen 443 ssl; } } stream {" + server + "} }", []string{"P-256:443"}},
		"two servers on a port": {"stream { server { listen 993 ssl; server_name a; }" + server + curve + "} }",
			[]string{"P-256: another site decides"}},
		"mail":                {web + "mail { " + curve + server + "} }", []string{"P-256:993"}},
		"mail, replaced":      {"mail { " + curve + server + other + "} }", []string{"P-256: replaced", "X25519:993"}},
		"mail, once asked":    {"mail { server { listen 143; starttls on; " + curve + "} server { listen 110; " + other + "} }", []string{"P-256:143", "X25519: no TLS"}},
		"mail, asked for all": {"mail { starttls only; " + curve + " server { listen 143; } }", []string{"P-256:143"}},
		// Not tried.
		"no servers": {web + "stream { " + curve + " }", []string{"P-256: not known"}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/sbin/nginx", "nginx/1.31.11\x00")
		write(t, root, "/etc/nginx/nginx.conf", test.config)
		if got := used(read(root)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

func TestApachePorts(t *testing.T) {
	t.Parallel()
	host := func(address, text string) string {
		return "<VirtualHost " + address + ">\nSSLEngine on\n" + text + "\n</VirtualHost>\n"
	}
	const groups, other = "SSLOpenSSLConfCmd Groups P-256\n", "SSLOpenSSLConfCmd Curves X25519\n"
	const protocol = "SSLProtocol TLSv1.2\n"
	for name, test := range map[string]struct {
		text string
		want []string
	}{
		"groups, first":              {host("*:443", groups) + host("*:443", ""), []string{"Groups P-256:443"}},
		"groups, second":             {host("*:443", "") + host("*:443", groups), []string{"Groups P-256: another site decides"}},
		"groups for all":             {groups + host("*:443", ""), []string{"Groups P-256:443"}},
		"for all, replaced":          {groups + host("*:443", other) + host("*:443", ""), []string{"Groups P-256: replaced", "Curves X25519:443"}},
		"for all, replaced too late": {groups + host("*:443", "") + host("*:443", other), []string{"Groups P-256:443", "Curves X25519: another site decides"}},
		"another command":            {groups + host("*:443", "SSLOpenSSLConfCmd MaxProtocol TLSv1.3"), []string{"Groups P-256:443", "MaxProtocol TLSv1.3:443"}},
		"set twice":                  {host("*:443", groups+other), []string{"Groups P-256: replaced", "Curves X25519:443"}},
		"versions, second":           {host("*:443", "") + host("*:443", protocol), []string{"TLSv1.2:443"}},
		"versions, one of two":       {protocol + host("*:443", "SSLProtocol all") + host("*:443", ""), []string{"TLSv1.2:443", "all:443"}},
		"versions, both":             {protocol + host("*:443", "SSLProtocol all") + host("*:443", "SSLProtocol all"), []string{"TLSv1.2: replaced", "all:443", "all:443"}},

		// By Apache's manual.
		"no TLS there":            {host("*:443", "") + "<VirtualHost *:80>\n" + groups + "</VirtualHost>\n", []string{"Groups P-256: no TLS"}},
		"this machine only":       {"Listen 127.0.0.1:443\n" + host("*:443", groups), []string{"Groups P-256:443 local"}},
		"no virtual host":         {"Listen 443\nSSLEngine on\n" + groups, []string{"Groups P-256:443"}},
		"the TLS module's own":    {"<IfModule mod_ssl.c>\n" + groups + host("*:443", other) + "</IfModule>\n", []string{"Groups P-256: replaced", "Curves X25519:443"}},
		"replaced on a condition": {groups + host("*:443", "<IfDefine X>\n"+other+"</IfDefine>"), []string{"Groups P-256:443", "Curves X25519:443"}},
		"first on a condition":    {"<IfDefine X>\n" + host("*:443", "") + "</IfDefine>\n" + host("*:443", groups), []string{"Groups P-256:443"}},

		// Left to count.
		"every port":  {host("*", groups), []string{"Groups P-256: not known"}},
		"no sites":    {groups, []string{"Groups P-256: not known"}},
		"in a folder": {host("*:443", "") + "<Directory /x>\nSSLCipherSuite HIGH\n</Directory>\n", []string{"HIGH: not known"}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/sbin/httpd", "")
		write(t, root, "/etc/httpd/conf/httpd.conf", test.text)
		if got := used(read(root)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}
