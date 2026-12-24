package servicesettings

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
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
		{"not Caddy's own TLS", "{\n  servers {\n    protocols h1 h2\n  }\n}\na.example {\n  reverse_proxy https://b {\n    transport http {\n      tls_curves x25519\n    }\n  }\n}\n", []string{}},
		{"this machine only", "a.example {\n  bind 127.0.0.1 ::1\n  tls {\n    curves x25519\n  }\n}\n", []string{"curves x25519 local restricts"}},
		{"and another address", "a.example {\n  bind 127.0.0.1\n  bind 192.0.2.1\n  tls {\n    curves x25519\n  }\n}\n", []string{"curves x25519 restricts"}},
		{"this machine only, for all", "{\n  default_bind localhost\n}\n" + site("curves x25519") + "b.example {\n  bind 0.0.0.0\n  tls {\n    curves x25519\n  }\n}\n",
			[]string{"curves x25519 local restricts", "curves x25519 restricts"}},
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
		{"for the servers behind it", "http:\n  serversTransports:\n    a:\n      maxVersion: VersionTLS12\n", []string{}},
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
	for _, s := range Read(root) {
		versions = append(versions, versionsNamed(s)...)
	}
	if !reflect.DeepEqual(versions, []string{"TLS 1.1"}) {
		t.Errorf("versions: %q", versions)
	}
}

func TestCaddyVersions(t *testing.T) {
	for value, want := range map[string][]string{"tls1.2 tls1.2": {"TLS 1.2"}, "tls1.2 tls1.3": {"TLS 1.2", "TLS 1.3"}, "tls1.3": {"TLS 1.3"}, "": {}} {
		if got := versionsNamed(servicereport.Setting{Service: "Caddy", Name: "protocols", Value: value}); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
}
