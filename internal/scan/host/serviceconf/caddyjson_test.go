package serviceconf

import (
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// asJSON is a Caddy that was started with this file.
func asJSON(t *testing.T, root, text string) Layout {
	t.Helper()
	write(t, root, "/s/caddy.json", text)
	return Named{Caddy.Name: {{Program: "/p", Files: []string{"/s/caddy.json"}}}}.Layouts(root, Caddy)[0]
}

// As Caddy 2.11.9 made it from a Caddyfile and saved it, with a secret put in.
const caddySaved = `{"apps":{"http":{"http_port":8080,"servers":{"srv0":{"listen":["127.0.0.1:443"],"routes":[{"match":[{"host":["a.example"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","tls":{"curves":["x25519"]}},"upstreams":[{"dial":"127.0.0.1:7999"}]}]}]}],"terminal":true}],"tls_connection_policies":[{"match":{"sni":["a.example"]},"cipher_suites":["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA","TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],"curves":["x25519","secp256r1"],"protocol_min":"tls1.2","protocol_max":"tls1.2"},{}]},"srv3":{"listen":[":8080"],"routes":[{"match":[{"host":["plain.example"]}]}]}}},"tls":{"certificates":{"load_files":[{"certificate":"/certs/one.pem","key":"/certs/one.key","tags":["cert0"]}]},"automation":{"policies":[{"issuers":[{"challenges":{"dns":{"provider":{"api_token":"hunter2"}}}}]}]}}}}` + "\n"

func TestCaddyJSON(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	layout := asJSON(t, root, caddySaved)
	got := []string{}
	for _, o := range CaddyJSONOptions(root, layout) {
		if o.Line != 0 {
			t.Errorf("%s: line %d of a file that is all one line", o.Name, o.Line)
		}
		got = append(got, o.Name+"="+strings.Join(o.Values, " ")+" on "+strings.Join(o.Listen, " ")+" to "+strings.Join(o.Servers, " "))
	}
	want := []string{
		"srv0.transport[127.0.0.1:7999].tls.curves=x25519 on 127.0.0.1:443 to 127.0.0.1:7999",
		"srv0.tls_connection_policies[a.example].cipher_suites=TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 on 127.0.0.1:443 to ",
		"srv0.tls_connection_policies[a.example].curves=x25519 secp256r1 on 127.0.0.1:443 to ",
		"srv0.tls_connection_policies[a.example].protocol_min=tls1.2 on 127.0.0.1:443 to ",
		"srv0.tls_connection_policies[a.example].protocol_max=tls1.2 on 127.0.0.1:443 to ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if sites := describe(WebHosts(root, Named{Caddy.Name: {{Program: "/p", Files: []string{"/s/caddy.json"}}}})); !slices.Equal(sites, []string{"443: a.example"}) {
		t.Errorf("sites: %q", sites)
	}
	write(t, root, "/data/caddy/certificates/acme/a.example/a.example.crt", "x")
	certificates := CaddyCertificates(root, layout)
	if len(certificates) != 2 || certificates[0] != (NamedCertificate{Config: "/s/caddy.json", Certificate: "/certs/one.pem", Key: "/certs/one.key"}) ||
		path.Base(certificates[1].Certificate) != "a.example.crt" {
		t.Errorf("certificates: %+v", certificates)
	}
}

func TestCaddyJSONOptions(t *testing.T) {
	t.Parallel()
	// server puts one in the rest of the file.
	server := func(text string) string { return "{\"apps\": {\"http\": {\"servers\": {\"s\": {\n" + text + "\n}}}}}" }
	proxy := func(text string) string {
		return `{"handler": "reverse_proxy", "transport": {"tls": {"curves": ["x25519"]}}, ` + text + `}`
	}
	for name, test := range map[string]struct{ text, want string }{
		"capitals":         {server(`"TLS_Connection_Policies": [{"Curves": ["x25519"]}]`), "s.tls_connection_policies.curves 2"},
		"empty list":       {server(`"tls_connection_policies": [{"curves": []}]`), ""},
		"two servers":      {server(`"routes": [{"handle": [` + proxy(`"upstreams": [{"dial": "a:1"}, {"dial": "b:1"}]`) + `]}]`), "s.transport[a:1].tls.curves 2 a:1,b:1"},
		"found at run":     {server(`"routes": [{"handle": [` + proxy(`"dynamic_upstreams": {"source": "a"}, "upstreams": [{"dial": "a:1"}]`) + `]}]`), "s.transport[a:1].tls.curves 2"},
		"the same twice":   {server(`"routes": [{"handle": [` + proxy(`"upstreams": [{"dial": "a:1"}]`) + "," + proxy(`"upstreams": [{"dial": "a:1"}]`) + `]}]`), "s.transport[a:1].tls.curves 2 a:1; s.transport[a:1].tls#2.curves 2 a:1"},
		"another app":      {`{"apps": {"layer4": {"servers": {"s": {"tls_connection_policies": [{"curves": ["x25519"]}]}}}}}`, ""},
		"not a server map": {`{"apps": {"http": {"servers": ["tls_connection_policies"]}}}`, ""},
		"cut short":        {`{"apps": {"http": {"servers": {"s": {"tls_connection_policies": [{"curves": ["x25519"`, ""},
	} {
		root, got := t.TempDir(), []string{}
		for _, o := range CaddyJSONOptions(root, asJSON(t, root, test.text)) {
			got = append(got, strings.TrimSpace(o.Name+" "+string(rune('0'+o.Line))+" "+strings.Join(o.Servers, ",")))
		}
		if strings.Join(got, "; ") != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	// What is in the usual place is a Caddyfile, whatever it looks like.
	root := t.TempDir()
	write(t, root, "/etc/caddy/Caddyfile", caddySaved)
	if got := CaddyJSONOptions(root, Caddy); len(got) != 0 {
		t.Errorf("the usual file: %+v", got)
	}
}

// Which servers take TLS, for the names of sites (tried with 2.11.9).
func TestCaddyJSONSites(t *testing.T) {
	t.Parallel()
	const host = `"routes": [{"match": [{"host": ["a.example", "{env.SITE}"]}]}]`
	const policy = `, "tls_connection_policies": [{"curves": ["x25519"]}]`
	for name, test := range map[string]struct{ text, want string }{
		"by itself":         {`"listen": [":7443", "tcp/[::1]:8443", "unix//run/s"], ` + host, "7443: a.example|8443: a.example"},
		"plain HTTP's port": {`"listen": [":80"], ` + host + policy, ""},
		"switched off":      {`"listen": [":7080"], "automatic_https": {"disable": true}, ` + host, ""},
		"off with a policy": {`"listen": [":7080"], "automatic_https": {"disable": true}, ` + host + policy, "7080: a.example"},
		"no names":          {`"listen": [":7080"]` + policy, ""},
	} {
		root := t.TempDir()
		write(t, root, "/s/c.json", `{"apps": {"http": {"servers": {"s": {`+test.text+`}}}}}`)
		got := describe(WebHosts(root, Named{Caddy.Name: {{Program: "/p", Files: []string{"/s/c.json"}}}}))
		if strings.Join(got, "|") != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

func TestCaddyListen(t *testing.T) {
	t.Parallel()
	for address, want := range map[string]int{":443": 443, "tcp/127.0.0.1:8443": 8443, "[::1]:443": 443, "tcp6/[::1]:443": 443, "unix//run/caddy.sock": 0,
		"unix//run/caddy.sock|0222": 0, "fd/3": 0, ":8443-8445": 0, "{env.LISTEN}": 0, "": 0} {
		if got, _ := CaddyListen(address); got != want {
			t.Errorf("%q: got %d, want %d", address, got, want)
		}
	}
}

// Where Caddy saves what it runs with, and that it is read before the file it was told of.
func TestCaddyResumes(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		variables map[string]string
		want      string
	}{
		{map[string]string{"XDG_CONFIG_HOME": "/config", "HOME": "/root"}, "/config/caddy/autosave.json"},
		{map[string]string{"XDG_CONFIG_HOME": "", "HOME": "/var/lib/caddy"}, "/var/lib/caddy/.config/caddy/autosave.json"},
		{nil, "caddy/autosave.json"}, // from the folder it was started in
	} {
		got := caddyNamed(processreport.Start{Arguments: strings.Fields("caddy run --environ --resume --config /a/site"), Variables: test.variables})
		if !slices.Equal(got, []string{test.want, "/a/site"}) {
			t.Errorf("%v: got %q", test.variables, got)
		}
	}
	root := t.TempDir()
	named := Named{Caddy.Name: {{Program: "/p", Files: []string{"/c/autosave.json", "/s/site"}}}}
	write(t, root, "/s/site", "https://site.example {\n}\n")
	if got := describe(WebHosts(root, named)); !slices.Equal(got, []string{"443: site.example"}) {
		t.Errorf("nothing saved: %q", got)
	}
	write(t, root, "/c/autosave.json", caddySaved)
	if got := describe(WebHosts(root, named)); !slices.Equal(got, []string{"443: a.example"}) {
		t.Errorf("saved: %q", got)
	}
}

// Whatever is in the file, nothing is given that was not asked for.
func FuzzCaddyJSON(f *testing.F) {
	f.Add(caddySaved)
	f.Add(`{"apps":{"http":{"servers":{"":{"tls_connection_policies":[[{"curves":["a"]}]],"upstreams":{"dial":"x"}}}}}}`)
	f.Fuzz(func(t *testing.T, text string) {
		root := t.TempDir()
		layout := asJSON(t, root, text)
		for _, o := range CaddyJSONOptions(root, layout) {
			word := o.Name[strings.LastIndex(o.Name, ".")+1:]
			if !slices.Contains(caddyPolicyOptions, word) || len(o.Values) == 0 {
				t.Errorf("%+v", o)
			}
		}
		CaddyCertificates(root, layout)
	})
}
