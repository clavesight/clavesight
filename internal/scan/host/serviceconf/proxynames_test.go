package serviceconf

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// Names in the settings of Caddy, Envoy and Traefik start from the folder that the program was
// started in. Each case was tried with the real program, 2026-12-26.
func TestNamesFromTheStartFolder(t *testing.T) {
	t.Parallel()
	const envoyListener = `address: { socket_address: { address: 0.0.0.0, port_value: 7443 } }
  filter_chains:
  - transport_socket:
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
        common_tls_context: { tls_certificates: [ { certificate_chain: { filename: certs/one.pem }, private_key: { filename: certs/one.key } } ] }
`
	texts := map[string]string{
		// Beside the settings too, where none of them look.
		"/c/certs/one.pem": "x", "/c/certs/one.key": "x", "/w/certs/one.pem": "x", "/w/certs/one.key": "x",
		"/w/folder/a.pem": "x", "/w/folder/in/b.pem": "x", "/w/folder/c.crt": "x",
		"/c/Caddyfile":       ":7443 {\n tls certs/one.pem certs/one.key\n}\n:7444 {\n tls certs/none.pem certs/none.key\n}\n:7445 {\n tls {$CERT} {$KEY}\n}\n",
		"/c/caddy.json":      `{"apps":{"tls":{"certificates":{"load_files":[{"certificate":"certs/one.pem","key":"certs/one.key"}],"load_folders":["folder","/"]}}}}`,
		"/c/envoy.yaml":      "static_resources:\n  listeners:\n  - " + strings.ReplaceAll(envoyListener, "\n  ", "\n    "),
		"/c/dynamic.yaml":    "dynamic_resources:\n  lds_config: { path_config_source: { path: sub/lds.yaml } }\n",
		"/w/sub/lds.yaml":    "resources:\n- \"@type\": type.googleapis.com/envoy.config.listener.v3.Listener\n  " + envoyListener,
		"/c/traefik.yml":     "providers:\n  file:\n    filename: /c/traefik-dyn.yml\n",
		"/c/traefik-dyn.yml": "tls:\n  certificates:\n    - certFile: certs/one.pem\n      keyFile: certs/one.key\n    - certFile: certs/none.pem\n      keyFile: certs/none.key\n",
	}
	one := []string{"/w/certs/one.pem /w/certs/one.key"}
	for name, test := range map[string]struct {
		line string
		want []string
	}{
		"Caddyfile":          {"caddy run --config /c/Caddyfile", one},
		"Caddy's JSON":       {"caddy run --config /c/caddy.json", append(slices.Clone(one), "/w/folder/a.pem /w/folder/a.pem", "/w/folder/in/b.pem /w/folder/in/b.pem")},
		"Envoy":              {"envoy -c /c/envoy.yaml", one},
		"a file Envoy names": {"envoy -c /c/dynamic.yaml", one},
		"Traefik":            {"traefik --configFile=/c/traefik.yml", one},
	} {
		root := t.TempDir()
		for file, text := range texts {
			write(t, root, file, text)
		}
		for _, folder := range []string{"/w", ""} { // it cannot always be told
			named, got := startedIn(folder, test.line), []string{}
			certificates := []NamedCertificate{}
			for _, layout := range named.Layouts(root, Caddy) {
				certificates = append(certificates, CaddyCertificates(root, layout)...)
			}
			for _, layout := range named.Layouts(root, Envoy) {
				certificates = append(certificates, EnvoyCertificates(root, layout)...)
			}
			for _, start := range named.Traefiks() {
				certificates = append(certificates, start.Read(root).Certificates()...)
			}
			for _, one := range certificates {
				got = append(got, one.Certificate+" "+one.Key)
			}
			want := test.want
			if folder == "" {
				want = []string{}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s in %q: got %q, want %q", name, folder, got, want)
			}
		}
	}
}

// startedIn is what is known of a program that was started with this command line.
func startedIn(folder, line string) Named {
	arguments := strings.Fields(line)
	process := processreport.Process{Program: "/usr/bin/" + arguments[0], Settings: map[string]string{}}
	for _, setting := range NamedSettings() {
		if setting.UsedBy(processreport.Program{Name: arguments[0]}) {
			if value := setting.Value(processreport.Start{Arguments: arguments, Folder: folder}); value != "" {
				process.Settings[setting.Name] = value
			}
		}
	}
	return NamedIn([]processreport.Process{process})
}

func TestFullNames(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/w/a.pem", "x")
	for name, want := range map[string]string{"a.pem": "/w/a.pem", "./x/../a.pem": "/w/a.pem", "../w/a.pem": "/w/a.pem", "b.pem": "", "/b/./c.pem": "/b/c.pem", "": "",
		"{{ .Cert }}": "", "/a/{{ .Cert }}": "", "-----BEGIN CERTIFICATE-----": "", "a\nb": ""} {
		if got := (namesFrom{root, "/w"}).full(name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}
