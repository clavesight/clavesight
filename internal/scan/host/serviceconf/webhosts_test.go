package serviceconf

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// describe gives each port as "443: a.example.com b.example.com | skipped: why; why".
func describe(ports []WebPort) []string {
	got := []string{}
	for _, p := range ports {
		text := fmt.Sprintf("%d: %s", p.Port, strings.Join(p.Names, " "))
		if len(p.Skipped) > 0 {
			text += " | skipped: " + strings.Join(p.Skipped, "; ")
		}
		got = append(got, text)
	}
	return got
}

func TestWebHostsNginx(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/nginx/nginx.conf", `
events { }
http {
    include /etc/nginx/conf.d/*.conf;
    server {
        listen 80;
        server_name plain.example.com;
    }
    server {
        listen 443 ssl http2;
        listen [::]:443 ssl http2;
        server_name www.example.com example.com;
        location / { root /srv; }
    }
}
stream {
    server {
        listen 993 ssl;
        server_name imap.example.com;
    }
}
`)
	write(t, root, "/etc/nginx/conf.d/shop.conf", `
server {
    listen 192.0.2.1:443 ssl;
    server_name shop.example.com .example.org ~^(?<n>.+)\.example\.net$ *.cdn.example.com $host 203.0.113.9 _;
}
server {
    listen 8443 ssl;
    listen 8080;
}
server {
    listen unix:/run/nginx.sock ssl;
    server_name hidden.example.com;
}
`)
	// The conf.d file is included at the top of http, so its sites come first.
	want := []string{
		"443: shop.example.com example.org www.example.com example.com | skipped: a name that is a regular expression; a wildcard name; a name made from a variable; an IP address, which cannot be sent as a name",
		"8443: ",
	}
	if got := describe(WebHosts(root, nil)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestWebHostsApache(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/apache2/apache2.conf", "IncludeOptional sites-enabled/*.conf\n")
	write(t, root, "/etc/apache2/sites-enabled/a.conf", `
<VirtualHost *:80>
    ServerName plain.example.com
</VirtualHost>
<VirtualHost *:443>
    ServerName www.example.com:443
    ServerAlias example.com Shop.Example.com
    SSLEngine on
</VirtualHost>
<VirtualHost _default_:443 [::]:443>
    ServerName www.example.com
</VirtualHost>
<VirtualHost 192.0.2.1:8443>
    ServerName alt.example.com
    SSLEngine on
</VirtualHost>
<VirtualHost 192.0.2.1:9000>
    ServerName nossl.example.com
</VirtualHost>
`)
	want := []string{
		"443: www.example.com example.com shop.example.com",
		"8443: alt.example.com",
	}
	if got := describe(WebHosts(root, nil)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// TestWebHostsLimit: only the first names on a port are given, and that is
// said.
func TestWebHostsLimit(t *testing.T) {
	root := t.TempDir()
	names := []string{}
	for i := 0; i < 15; i++ {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	write(t, root, "/etc/nginx/nginx.conf", "http {\nserver {\nlisten 443 ssl;\nserver_name "+strings.Join(names, " ")+";\n}\n}\n")
	ports := WebHosts(root, nil)
	if len(ports) != 1 || len(ports[0].Names) != maxWebNames || ports[0].Names[0] != "h0.example.com" ||
		!strings.Contains(strings.Join(ports[0].Skipped, ";"), "more than 10 names") {
		t.Errorf("got %+v", ports)
	}
}

func TestWebHostsNothing(t *testing.T) {
	if got := WebHosts(t.TempDir(), nil); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

// FuzzWebHosts checks that no configuration file makes reading the names
// crash or hang.
func FuzzWebHosts(f *testing.F) {
	f.Add("http {\nserver {\nlisten 443 ssl;\nserver_name a b ~c;\n}\n}\n", "<VirtualHost *:443>\nServerName a\n</VirtualHost>\n", "{\nhttps_port 8443\n}\na, b {\n}\n", "listen l\nbind :443 ssl\nacl x ssl_fc_sni -i a b\n", "address: :8443\nHostSNI(`b.example.com`)\nport_value: 443\nserver_names: [a.example.com]\n")
	f.Add("http { server { listen [::]:99999 ssl; listen :; listen unix:; server_name }}}", "<VirtualHost>\n<VirtualHost :>\nServerName [::\n", "https://[::]:99999, :0 {\nx\n}}\n{ {\n", "frontend f\nbind :99999,:0,x:1-2 ssl crt-list /etc/haproxy/crt.list\nacl a ssl_fc_sni -m -f\nuse_backend b if { ssl_fc_sni\n", "address: \":443\"\nHost(`a`,\nserver_names:\n  - x\nport_value: 99999\nserver_names: [\n")
	f.Fuzz(func(t *testing.T, nginx, apache, caddy, haproxy, proxy string) {
		root := t.TempDir()
		write(t, root, "/etc/nginx/nginx.conf", nginx)
		write(t, root, "/etc/apache2/apache2.conf", apache)
		write(t, root, "/etc/caddy/Caddyfile", caddy)
		write(t, root, "/etc/haproxy/haproxy.cfg", haproxy)
		write(t, root, "/etc/haproxy/crt.list", haproxy) // the same text, read as a list
		write(t, root, "/etc/traefik/traefik.yml", proxy)
		write(t, root, "/etc/envoy/envoy.yaml", proxy)
		write(t, root, "/etc/prosody/prosody.cfg.lua", caddy)
		write(t, root, "/etc/ejabberd/ejabberd.yml", proxy)
		for _, port := range WebHosts(root, nil) {
			if len(port.Names) > maxWebNames || port.Port <= 0 || port.Port >= 65536 {
				t.Fatalf("bad result %+v", port)
			}
		}
	})
}

func TestWebHostsCaddy(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/caddy/Caddyfile", `
{
    email admin@example.com
}

(logging) {
    log
}

example.com, www.example.com {
    import logging
    reverse_proxy localhost:3000
}

https://Shop.Example.com:8443 {
    respond "shop"
}

http://plain.example.com {
    respond "plain"
}

:9443 {
    respond "no name"
}

*.wild.example.com {
    respond "wild"
}

{$SITE_ADDRESS} {
    respond "placeholder"
}
`)
	want := []string{
		"443: example.com www.example.com | skipped: a wildcard name",
		"8443: shop.example.com",
		"9443: ",
	}
	if got := describe(WebHosts(root, nil)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	// The global option https_port moves the default.
	write(t, root, "/etc/caddy/Caddyfile", "{\n    https_port 4443\n}\nexample.com {\n    respond ok\n}\n")
	if got, want := describe(WebHosts(root, nil)), []string{"4443: example.com"}; !reflect.DeepEqual(got, want) {
		t.Errorf("https_port: got %q want %q", got, want)
	}
}

func TestWebHostsHAProxy(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/haproxy/crt.list", `
# a comment
/etc/haproxy/a.pem [alpn h2,http/1.1] list.example.com !not.example.com
/etc/haproxy/b.pem
/etc/haproxy/c.pem *.wild.example.com
`)
	write(t, root, "/etc/haproxy/haproxy.cfg", `
global
    maxconn 100

defaults
    mode http

frontend web
    bind :80
    bind *:443,[::]:8443 ssl crt /etc/haproxy/site.pem alpn h2
    bind :9000 ssl crt-list /etc/haproxy/crt.list
    acl is_shop ssl_fc_sni -i Shop.Example.com
    acl is_end ssl_fc_sni_end -i .tail.example.com
    acl is_re ssl_fc_sni -m reg ^(a|b)\.example\.com$
    use_backend shop if is_shop
    use_backend blog if { ssl_fc_sni -i blog.example.com news.example.com } || is_re
    default_backend be

backend be
    acl not_a_site ssl_fc_sni -i ignored.example.com
    server s 127.0.0.1:1

listen plain
    bind :8080
    acl x ssl_fc_sni -i plain.example.com
`)
	// The names belong to the frontend, so each of its TLS ports gets them all.
	names := "list.example.com shop.example.com tail.example.com blog.example.com news.example.com | skipped: a wildcard name; a name that is a regular expression"
	want := []string{"443: " + names, "8443: " + names, "9000: " + names}
	if got := describe(WebHosts(root, nil)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestWebHostsTraefik(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/traefik/traefik.yml", `
entryPoints:
  web:
    address: ":80"
  websecure:
    address: ":443"
providers:
  file:
    directory: /srv/traefik
`)
	write(t, root, "/srv/traefik/sites.yml", "http:\n  routers:\n    shop:\n      rule: \"Host(`shop.example.com`) || Host(`www.example.com`, `example.com`)\"\n      tls: {}\n    wild:\n      rule: HostRegexp(`{sub:.+}.example.com`)\n")
	write(t, root, "/etc/traefik/dynamic/tcp.toml", "[tcp.routers.mail]\n  rule = \"HostSNI(`mail.example.com`)\"\n[tcp.routers.any]\n  rule = \"HostSNI(`*`)\"\n")
	want := []string{
		"80: shop.example.com www.example.com example.com mail.example.com | skipped: a wildcard name",
		"443: shop.example.com www.example.com example.com mail.example.com | skipped: a wildcard name",
	}
	if got := describe(WebHosts(root, nil)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestWebHostsEnvoy(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/envoy/envoy.yaml", `
static_resources:
  listeners:
  - name: https
    address:
      socket_address: { address: 0.0.0.0, port_value: 8443 }
    filter_chains:
    - filter_chain_match:
        server_names: ["shop.example.com", "blog.example.com"]
    - filter_chain_match:
        server_names: [api.example.com, *.wild.example.com]
    - filter_chain_match:
        server_names:
          - "list.example.com"
          - other.example.com
        transport_protocol: tls
admin:
  address:
    socket_address: { address: 127.0.0.1, port_value: 9901 }
`)
	names := "shop.example.com blog.example.com api.example.com list.example.com other.example.com | skipped: a wildcard name"
	want := []string{"8443: " + names, "9901: " + names}
	if got := describe(WebHosts(root, nil)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
