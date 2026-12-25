package servicesettings

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

func TestCaddy(t *testing.T) {
	t.Parallel()
	site := func(tls string) string { return "a.example {\n  tls internal {\n" + tls + "\n  }\n}\n" }
	tryFiles(t, "/usr/bin/caddy", "/etc/caddy/Caddyfile", []fileTest{
		{"nothing set", "a.example {\n  respond ok\n}\n", []string{}},
		{"classical", site("curves x25519 secp256r1"), []string{"curves x25519 secp256r1 restricts"}},
		{"ML-KEM named", site("curves x25519 x25519mlkem768"), []string{"curves x25519 x25519mlkem768"}},
		{"added on a second line", site("curves x25519\ncurves x25519mlkem768"), []string{"curves x25519 x25519mlkem768"}},
		{"an empty list", site("curves"), []string{"curves "}},
		{"carried on", site("curves \\\n x25519"), []string{"curves x25519 restricts"}},
		{"TLS 1.2 only", site("protocols tls1.2 tls1.2"), []string{"protocols tls1.2 tls1.2 restricts"}},
		{"the lowest version", site("protocols tls1.2"), []string{"protocols tls1.2"}},
		{"both", site("protocols tls1.2 tls1.3"), []string{"protocols tls1.2 tls1.3"}},
		{"the last counts", site("protocols tls1.2 tls1.2\nprotocols tls1.2 tls1.3"), []string{"protocols tls1.2 tls1.3"}},
		{"known when it runs", site("curves {$CURVES}\nprotocols tls1.2 {$MAX}"), []string{"curves {$CURVES}", "protocols tls1.2 {$MAX}"}},
		{"cipher suites", site("ciphers TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"), []string{"ciphers TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}},
		{"a piece to import", "(weak) {\n  tls {\n    curves secp256r1\n  }\n}\na.example {\n  import weak\n}\n", []string{"curves secp256r1 restricts"}},
		{"no braces", "a.example\ntls {\n  curves x25519\n}\n", []string{"curves x25519 restricts"}},
		{"HTTP versions, and a server behind it", "{\n  servers {\n    protocols h1 h2\n  }\n}\na.example {\n  reverse_proxy https://b {\n    transport http {\n      tls_curves x25519\n    }\n  }\n}\n", []string{"tls_curves x25519 restricts"}},
		{"this machine only", "a.example {\n  bind 127.0.0.1 ::1\n  tls {\n    curves x25519\n  }\n}\n", []string{"curves x25519 local restricts"}},
		{"and another address", "a.example {\n  bind 127.0.0.1\n  bind 192.0.2.1\n  tls {\n    curves x25519\n  }\n}\n", []string{"curves x25519 restricts"}},
		{"this machine only, for all", "{\n  default_bind localhost\n}\n" + site("curves x25519") + "b.example {\n  bind 0.0.0.0\n  tls {\n    curves x25519\n  }\n}\n",
			[]string{"curves x25519 local restricts", "curves x25519 restricts"}},
	})
}

// The connections to the servers behind Caddy. Seen with 2.11.9, but for those marked so.
func TestCaddyServers(t *testing.T) {
	t.Parallel()
	proxy := func(servers, transport string) string {
		return "a.example {\n  reverse_proxy " + servers + " {\n    transport http {\n" + transport + "\n    }\n  }\n}\n"
	}
	const piece, whole = "(part) {\n  tls_curves x25519\n}\n", "(whole) {\n  transport http {\n    tls_curves x25519\n  }\n}\n"
	tryFiles(t, "/usr/bin/caddy", "/etc/caddy/Caddyfile", []fileTest{
		{"nothing set", proxy("https://b", "tls"), []string{}},
		{"classical", proxy("https://b", "tls_curves x25519"), []string{"tls_curves x25519 restricts"}},
		{"the last counts", proxy("b:443", "tls_curves x25519\ntls_curves x25519mlkem768"), []string{"tls_curves x25519mlkem768"}},
		{"a piece", piece + proxy("https://b", "import part"), []string{"tls_curves x25519 restricts"}},
		{"a piece with the block", whole + "a.example {\n  reverse_proxy https://b {\n    import whole\n  }\n}\n", []string{"tls_curves x25519 restricts"}},
		{"a server handed over", "(p) {\n  reverse_proxy https://{args[0]} {\n    transport http {\n      tls_curves {args[1]}\n    }\n  }\n}\na.example {\n  import p 127.0.0.1 x25519\n}\nb.example {\n  import p b x25519\n}\n",
			[]string{"tls_curves x25519 local restricts", "tls_curves x25519 restricts"}},
		// Not tried.
		{"a site without TLS", "http://" + proxy("https://b", "tls_curves x25519"), []string{"tls_curves x25519 restricts"}},
		{"inside another block", "a.example {\n  handle /x {\n    reverse_proxy https://b {\n      transport http {\n        tls_curves x25519\n      }\n    }\n  }\n}\n", []string{"tls_curves x25519 restricts"}},
		{"known when it runs", proxy("https://b", "tls_curves {$C}"), []string{"tls_curves {$C}"}},
		{"this machine", proxy("https://127.0.0.1:8443 https://[::1] localhost:1 :8444 unix//run/a.sock", "tls_curves x25519"), []string{"tls_curves x25519 local restricts"}},
		{"with a path", proxy("/api/* https://127.0.0.1:8443", "tls_curves x25519"), []string{"tls_curves x25519 local restricts"}},
		{"one of two away", proxy("https://127.0.0.1:8443 https://b", "tls_curves x25519"), []string{"tls_curves x25519 restricts"}},
		{"named in a line", "a.example {\n  reverse_proxy @m {\n    to https://localhost\n    transport http {\n      tls_curves x25519\n    }\n  }\n}\n", []string{"tls_curves x25519 local restricts"}},
		{"found when it runs", "a.example {\n  reverse_proxy https://localhost {\n    dynamic srv b\n    transport http {\n      tls_curves x25519\n    }\n  }\n}\n", []string{"tls_curves x25519 restricts"}},
	})
	tryPorts(t, "/usr/bin/caddy", "/etc/caddy/Caddyfile", map[string]portTest{
		"not imported": {whole + "a.test {\n}\n", []string{"x25519: not imported"}},
		"imported":     {whole + "a.test {\n reverse_proxy b {\n import whole\n }\n}\n", []string{"x25519: not known"}},
	})
}

// The connections to the servers behind Traefik. Seen with 3.8.3, but for those marked so.
func TestTraefikServers(t *testing.T) {
	t.Parallel()
	http := func(services string) string {
		return "http:\n  serversTransports:\n    Strict:\n      maxVersion: VersionTLS12\n  services:\n" + services
	}
	service := func(name, transport, url string) string {
		return "    " + name + ":\n      loadBalancer:\n        serversTransport: " + transport + "\n        servers:\n          - url: " + url + "\n"
	}
	const restricts, local = "serversTransports.maxVersion VersionTLS12 restricts", "serversTransports.maxVersion VersionTLS12 local restricts"
	tryFiles(t, "/usr/bin/traefik", "/etc/traefik/traefik.yml", []fileTest{
		{"groups", "http: {serversTransports: {a: {curvePreferences: [X25519]}}}\n", []string{"serversTransports.curvePreferences X25519 restricts"}},
		{"ML-KEM named", "http: {serversTransports: {a: {curvePreferences: [X25519MLKEM768, X25519]}}}\n", []string{"serversTransports.curvePreferences X25519MLKEM768 X25519"}},
		{"the usual one", "serversTransport:\n  maxVersion: VersionTLS12\n", []string{"serversTransport.maxVersion VersionTLS12 restricts"}},
		{"for TCP", "tcp:\n  serversTransports:\n    a:\n      tls:\n        maxVersion: VersionTLS12\n", []string{restricts}},
		{"used", http(service("s", "Strict@file", "https://b")), []string{restricts}},
		// Not tried.
		{"the usual one for TCP", "tcpServersTransport:\n  tls:\n    minVersion: VersionTLS12\n", []string{"tcpServersTransport.minVersion VersionTLS12"}},
		{"TCP, not in its tls", "tcp:\n  serversTransports:\n    a:\n      maxVersion: VersionTLS12\n", []string{}},
		{"this machine", http(service("s", "Strict", "https://127.0.0.1:8443")), []string{local}},
		{"one of two away", http(service("s", "Strict", "https://127.0.0.1:8443") + service("r", "Strict", "https://b")), []string{restricts}},
		{"the other has another", http(service("s", "Strict", "https://127.0.0.1:8443") + service("r", "other", "https://b")), []string{local}},
		{"without TLS", http(service("s", "Strict", "http://127.0.0.1:8443")), []string{restricts}},
		{"a template", http(service("s", "Strict", "'{{ env \"U\" }}'") + service("r", "Strict", "https://127.0.0.1")), []string{restricts}},
		{"a transport known later", http(service("s", "Strict", "https://127.0.0.1") + service("r", "'{{ env \"T\" }}'", "https://b")), []string{restricts}},
		{"TCP on this machine", "tcp:\n  serversTransports:\n    a:\n      tls:\n        maxVersion: VersionTLS12\n  services:\n    s:\n      loadBalancer:\n        serversTransport: a\n        servers:\n          - address: localhost:993\n            tls: true\n",
			[]string{local}},
	})
}

func TestTraefik(t *testing.T) {
	t.Parallel()
	options := func(text string) string {
		return "entryPoints:\n  web:\n    address: ':443'\ntls:\n  options:\n    default:\n      " + text + "\n"
	}
	tryFiles(t, "/usr/bin/traefik", "/etc/traefik/traefik.yml", []fileTest{
		{"nothing set", "entryPoints:\n  web:\n    address: :443\n", []string{}},
		{"classical", options("curvePreferences: [X25519, CurveP256]"), []string{"curvePreferences X25519 CurveP256 restricts"}},
		{"ML-KEM named", options("curvePreferences:\n        - X25519\n        - X25519MLKEM768"), []string{"curvePreferences X25519 X25519MLKEM768"}},
		{"an empty list", options("curvePreferences: []"), []string{"curvePreferences "}},
		{"TLS 1.2 only", options("maxVersion: VersionTLS12"), []string{"maxVersion VersionTLS12 restricts"}},
		{"TLS 1.3", options("maxVersion: VersionTLS13"), []string{"maxVersion VersionTLS13"}},
		{"a version Traefik ignores", options("maxVersion: TLS12"), []string{"maxVersion TLS12"}},
		{"any capitals", options("maxversion: VersionTLS12"), []string{"maxVersion VersionTLS12 restricts"}},
		{"the lowest version", options("minVersion: VersionTLS12"), []string{"minVersion VersionTLS12"}},
		{"a template", options("curvePreferences: ['{{ env \"C\" }}']"), []string{"curvePreferences {{ env \"C\" }}"}},
		{"for the servers behind it", "http:\n  serversTransports:\n    a:\n      maxVersion: VersionTLS12\n", []string{"serversTransports.maxVersion VersionTLS12 restricts"}},
		{"this machine only", "entryPoints:\n  web:\n    address: 127.0.0.1:443\n  more:\n    address: '[::1]:444/tcp'\ntls:\n  options:\n    a:\n      maxVersion: VersionTLS12\n",
			[]string{"maxVersion VersionTLS12 local restricts"}},
	})
}

// The options are usually in files that the main one names.
func TestTraefikFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for file, text := range map[string]string{
		"/usr/local/bin/traefik":       "",
		"/usr/local/etc/traefik.toml":  "[entryPoints.web]\n  address = \":443\"\n[providers.file]\n  directory = \"/srv/traefik\"\n",
		"/srv/traefik/a.toml":          "tls.options.b.maxVersion = \"VersionTLS12\"\n[tls.options.\"a.b\"]\n  curvePreferences = [\n    \"X25519\",\n  ]\n",
		"/srv/traefik/more/b.yaml":     "tls:\n  options:\n    c:\n      minVersion: VersionTLS11\n",
		"/srv/traefik/c.json":          "{}",
		"/srv/traefik/d.yml.bak":       "tls:\n  options:\n    c:\n      maxVersion: VersionTLS12\n",
		"/etc/traefik/dynamic/e.yml":   "tls:\n  options:\n    e:\n      maxVersion: VersionTLS11\n",
		"/etc/other/dynamic/never.yml": "tls:\n  options:\n    e:\n      maxVersion: VersionTLS11\n",
	} {
		write(t, root, file, text)
	}
	want := []string{"maxVersion VersionTLS12 restricts", "curvePreferences X25519 restricts", "minVersion VersionTLS11", "maxVersion VersionTLS11 restricts"}
	if got := found(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	versions := []string{}
	for _, s := range read(root) {
		versions = append(versions, servicesettings.VersionsNamed(s)...)
	}
	if !reflect.DeepEqual(versions, []string{"TLS 1.1"}) {
		t.Errorf("versions: %q", versions)
	}
}
