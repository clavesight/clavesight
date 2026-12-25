package servicesettings

import (
	"reflect"
	"testing"
)

// Seen with nginx 1.22 to 1.31 (nginxservers.go says which), but for those marked so.
func TestNginxServers(t *testing.T) {
	t.Parallel()
	const old, current = "nginx/1.22.1\x00", "nginx/1.31.11\x00"
	const pass, x25519, p256 = "proxy_pass https://b.test;", "proxy_ssl_conf_command Groups X25519;", "proxy_ssl_conf_command Groups P-256;"
	const oldVersions = "proxy_ssl_protocols " + nginxOldVersions + " default"
	http := func(text string) string { return "events { }\nhttp { server { listen 80; " + text + " } }\n" }
	for name, test := range map[string]struct {
		version, config string
		want            []string
	}{
		"nothing set":            {current, http(pass), []string{}},
		"groups":                 {current, http(x25519 + pass), []string{"proxy_ssl_conf_command Groups X25519 restricts"}},
		"versions":               {current, http("proxy_ssl_protocols TLSv1.2;" + pass), []string{"proxy_ssl_protocols TLSv1.2 restricts"}},
		"replaced further in":    {current, http(p256 + "location / {" + x25519 + pass + "}"), []string{"proxy_ssl_conf_command Groups X25519 restricts"}},
		"by any command":         {current, http(p256 + "location / { proxy_ssl_conf_command MinProtocol TLSv1.2;" + pass + "}"), []string{"proxy_ssl_conf_command MinProtocol TLSv1.2"}},
		"for a block in a block": {current, http("location / {" + x25519 + "location /a { if ($x) {" + pass + "} } }"), []string{"proxy_ssl_conf_command Groups X25519 restricts"}},
		"known when it runs":     {current, http(x25519 + "proxy_pass $b;"), []string{"proxy_ssl_conf_command Groups X25519 restricts"}},
		"the last counts":        {current, http(p256 + x25519 + pass), []string{"proxy_ssl_conf_command Groups X25519 restricts"}},
		"cipher suites":          {current, http("proxy_ssl_ciphers AES128-SHA256;" + pass), []string{"proxy_ssl_ciphers AES128-SHA256"}},
		"stream":                 {current, "stream { server { listen 1; proxy_ssl on; proxy_ssl_protocols TLSv1.2; proxy_pass b.test:2; } }", []string{"proxy_ssl_protocols TLSv1.2 restricts"}},
		"gRPC":                   {current, http("grpc_ssl_conf_command Groups X25519; grpc_pass grpcs://b.test;"), []string{"grpc_ssl_conf_command Groups X25519 restricts"}},
		"an old version":         {old, http(pass), []string{oldVersions + " restricts"}},
		"an old version, told":   {old, http("proxy_ssl_protocols TLSv1.2 TLSv1.3;" + pass), []string{"proxy_ssl_protocols TLSv1.2 TLSv1.3"}},
		// Not tried.
		"without TLS":           {old, http(x25519 + "proxy_pass http://b.test;"), []string{}},
		"stream without TLS":    {old, "stream { server { listen 1; proxy_ssl_protocols TLSv1.2; proxy_pass b.test:2; } }", []string{}},
		"stream, off":           {old, "stream { proxy_ssl on; server { listen 1; proxy_ssl off; proxy_pass b.test:2; } }", []string{}},
		"an unknown version":    {"", http(pass), []string{}},
		"another module's":      {current, http("grpc_ssl_protocols TLSv1.2;" + pass), []string{}},
		"uwsgi":                 {current, http("uwsgi_ssl_protocols TLSv1.2; uwsgi_pass suwsgi://b.test:1;"), []string{"uwsgi_ssl_protocols TLSv1.2 restricts"}},
		"this machine":          {old, http(x25519 + "proxy_pass https://127.0.0.1:8443/x;"), []string{"proxy_ssl_conf_command Groups X25519 local restricts", oldVersions + " local restricts"}},
		"a socket":              {current, http(x25519 + "proxy_pass https://unix:/run/x.sock:/y;"), []string{"proxy_ssl_conf_command Groups X25519 local restricts"}},
		"a group here":          {current, "http { upstream u { server 127.0.0.1:1 weight=2; server unix:/x; } server { " + x25519 + "proxy_pass https://U/; } }", []string{"proxy_ssl_conf_command Groups X25519 local restricts"}},
		"a group, one away":     {current, "http { upstream u { server 127.0.0.1:1; server b.test:1; } server { " + x25519 + "proxy_pass https://u/; } }", []string{"proxy_ssl_conf_command Groups X25519 restricts"}},
		"here, and one away":    {current, http(x25519 + "location /a { proxy_pass https://localhost/; } location /b {" + pass + "}"), []string{"proxy_ssl_conf_command Groups X25519 restricts"}},
		"another section's":     {current, "http { upstream u { server 127.0.0.1:1; } }\nstream { server { listen 1; proxy_ssl on; proxy_ssl_protocols TLSv1.2; proxy_pass u; } }", []string{"proxy_ssl_protocols TLSv1.2 restricts"}},
		"a line of its own use": {current, http("location /a {" + x25519 + "} location /b {" + pass + "}"), []string{}},
	} {
		root := t.TempDir()
		write(t, root, "/usr/sbin/nginx", test.version)
		write(t, root, "/etc/nginx/nginx.conf", test.config)
		if got := found(root); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q\nwant %q", name, got, test.want)
		}
	}
}

// Red Hat's nginx offers TLS 1.3 to its visitors in old versions too, but not to the servers
// behind it (AlmaLinux 9's 1.20.1).
func TestNginxServersRedHat(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/etc/os-release", "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n")
	write(t, root, "/usr/sbin/nginx", "nginx/1.20.1\x00")
	write(t, root, "/etc/nginx/nginx.conf", "http { server { listen 443 ssl; location / { proxy_pass https://b.test; } } }\n")
	if got, want := found(root), []string{"proxy_ssl_protocols " + nginxOldVersions + " default restricts"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
