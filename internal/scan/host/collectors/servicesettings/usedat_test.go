package servicesettings

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// portTest is a configuration, and each setting's ports or why it has no effect.
type portTest struct {
	config string
	want   []string
}

func tryPorts(t *testing.T, program, file string, tests map[string]portTest) {
	t.Helper()
	for name, test := range tests {
		root := t.TempDir()
		write(t, root, program, "")
		write(t, root, file, test.config)
		if got := used(read(root)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q\nwant %q", name, got, test.want)
		}
	}
}

// Seen with HAProxy 2.8 and 3.2, but for those marked so.
func TestHAProxyPorts(t *testing.T) {
	t.Parallel()
	bind := func(words string) string { return "frontend w\n bind :443 ssl crt /x " + words + "\n" }
	const curves = "global\n ssl-default-bind-curves P-256\n"
	options := func(words string) string { return "global\n ssl-default-bind-options " + words + "\n" }
	tryPorts(t, "/usr/sbin/haproxy", "/etc/haproxy/haproxy.cfg", map[string]portTest{
		"a default":                {curves + bind(""), []string{"P-256:443"}},
		"replaced on the line":     {curves + bind("curves X25519"), []string{"P-256: replaced", "X25519:443"}},
		"replaced on one of two":   {curves + bind("curves X25519") + " bind 127.0.0.1:444 ssl crt /x\n", []string{"P-256:444 local", "X25519:443"}},
		"twice on a line":          {bind("curves P-256 curves X25519"), []string{"P-256: replaced", "X25519:443"}},
		"twice as a default":       {curves + " ssl-default-bind-curves X25519\n" + bind(""), []string{"P-256: replaced", "X25519:443"}},
		"versions apart":           {options("ssl-max-ver TLSv1.2") + bind("ssl-min-ver TLSv1.1"), []string{"TLSv1.2:443", "TLSv1.1:443"}},
		"the highest replaced":     {options("ssl-max-ver TLSv1.2") + bind("ssl-max-ver TLSv1.3"), []string{"TLSv1.2: replaced", "TLSv1.3:443"}},
		"forced, then the highest": {bind("force-tlsv12 ssl-max-ver TLSv1.3"), []string{": replaced", "TLSv1.3:443"}},
		"the highest, then forced": {bind("ssl-max-ver TLSv1.3 force-tlsv12"), []string{"TLSv1.3: replaced", ":443"}},
		"forced to TLS 1.3":        {options("force-tlsv12") + bind("force-tlsv13"), []string{": replaced", ":443"}},
		"TLS 1.3 off":              {options("no-tlsv13") + bind(""), []string{":443"}},
		"off, and a lowest":        {options("no-tlsv13 ssl-min-ver TLSv1.2") + bind(""), []string{": replaced", "TLSv1.2:443"}},
		"off, a lowest elsewhere":  {options("ssl-min-ver TLSv1.2") + bind("no-tlsv13"), []string{"TLSv1.2:443", ": replaced"}},
		// By HAProxy's manual.
		"several addresses": {"frontend w\n bind :443,[::1]:8443 ssl crt /x curves P-256\n", []string{"P-256:443 8443"}},
		// Left to count.
		"a range of ports": {"frontend w\n bind :8000-8010 ssl crt /x curves P-256\n", []string{"P-256: not known"}},
		"a socket file":    {"frontend w\n bind /run/x ssl crt /x curves P-256\n", []string{"P-256: not known local"}},
		"a variable":       {"frontend w\n bind :443 ssl crt /x curves P-256\n bind :\"${PORT}\" ssl crt /x\n" + curves, []string{"P-256: not known", "P-256:443"}},
	})
}

// Seen with Caddy 2.10 and 2.11, but for those marked so.
func TestCaddyPorts(t *testing.T) {
	t.Parallel()
	const curves = " tls {\n curves x25519\n }\n"
	const piece = "(Weak) {\n" + curves + "}\n"
	const inner = "(part) {\n curves x25519\n}\n"
	tls := func(address, lines string) string { return address + " {\n tls internal {\n " + lines + "\n }\n}\n" }
	tryPorts(t, "/usr/bin/caddy", "/etc/caddy/Caddyfile", map[string]portTest{
		"the usual port":       {"a.test {\n" + curves + "}\n", []string{"x25519:443"}},
		"another":              {"a.test:8443 {\n" + curves + "}\n", []string{"x25519:8443"}},
		"several":              {"a.test:8443, b.test:8444 {\n" + curves + "}\n", []string{"x25519:8443 8444"}},
		"one site of two":      {"a.test {\n" + curves + "}\nb.test:444 {\n}\n", []string{"x25519:443"}},
		"imported":             {piece + "a.test {\n import Weak\n}\nb.test:444 {\n import Weak\n}\nc.test:445 {\n}\n", []string{"x25519:443 444"}},
		"imported by a piece":  {piece + "(two) {\n import Weak\n}\na.test {\n import two\n}\n", []string{"x25519:443"}},
		"in the tls block":     {inner + tls("a.test", "import part") + tls("b.test:444", "import part") + tls("c.test:445", ""), []string{"x25519:443 444"}},
		"in one of a piece":    {inner + "(whole) {\n tls {\n import part\n }\n}\na.test {\n import whole\n}\n", []string{"x25519:443"}},
		"by way of another":    {inner + "(two) {\n import part\n}\n" + tls("a.test", "import two"), []string{"x25519:443"}},
		"added to":             {inner + tls("a.test", "import part\n curves x25519mlkem768") + tls("b.test:444", "import part"), []string{"x25519 x25519mlkem768:443", "x25519:444"}},
		"the last versions":    {"(old) {\n protocols tls1.2 tls1.2\n}\n(new) {\n protocols tls1.2 tls1.3\n}\n" + tls("a.test", "import old\n import new"), []string{"tls1.2 tls1.3:443"}},
		"and the other way":    {"(old) {\n protocols tls1.2 tls1.2\n}\n(new) {\n protocols tls1.2 tls1.3\n}\n" + tls("a.test", "import new\n import old"), []string{"tls1.2 tls1.2:443"}},
		"with words to put in": {"(words) {\n curves {args[0]}\n}\n" + tls("a.test", "import words x25519"), []string{"x25519:443"}},
		"other words in each": {"(whole) {\n tls {\n curves {args[0]}\n }\n}\na.test {\n import whole x25519\n}\nb.test:444 {\n import whole x25519mlkem768\n}\nc.test:445 {\n import whole x25519\n}\n",
			[]string{"x25519:443", "x25519mlkem768:444", "x25519:445"}},
		"a block in each": {"(whole) {\n tls {\n {block}\n }\n}\na.test {\n import whole {\n curves x25519\n }\n}\nb.test:444 {\n import whole {\n curves secp256r1\n }\n}\n",
			[]string{"x25519:443", "secp256r1:444"}},
		"after a block":          {"(p) {\n encode gzip\n}\na.test {\n import p {\n x\n }\n" + curves + " bind 127.0.0.1\n}\n", []string{"x25519:443 local"}},
		"an address handed over": {"(p) {\n bind {args[0]}\n}\na.test {\n import p 127.0.0.1\n" + curves + "}\n", []string{"x25519:443 local"}},
		"a site handed over":     {"(p) {\n {args[0]} {\n" + curves + " }\n}\nimport p a.test:8443\nimport p b.test:8444\n", []string{"x25519:8443 8444"}},
		// By Caddy's manual.
		"in no tls block":        {inner + tls("a.test", ""), []string{}},
		"in itself":              {"(part) {\n import part\n curves x25519\n}\n" + tls("a.test", "import other"), []string{}},
		"not imported":           {piece + "a.test {\n}\n", []string{"x25519: not imported"}},
		"by a piece that is not": {piece + "(two) {\n import Weak\n}\na.test {\n}\n", []string{"x25519: not imported"}},
		"by itself":              {"(a) {\n import a\n" + curves + "}\na.test {\n}\n", []string{"x25519: not known"}},
		"another port for all":   {"{\n https_port 8443\n}\na.test {\n" + curves + "}\n", []string{"x25519:8443"}},
		"imported in a file":     {piece + "import Weak\na.test {\n}\n", []string{"x25519: not known"}},
		// Left to count.
		"a port known later":  {"a.test:{$PORT} {\n" + curves + "}\n", []string{"x25519: not known"}},
		"a piece known later": {piece + "a.test {\n import {$PIECE}\n}\n", []string{"x25519: not known"}},
	})
}

// Seen with lighttpd 1.4.69 and 1.4.85, but for those marked so.
func TestLighttpdPorts(t *testing.T) {
	t.Parallel()
	const on = "server.port = 443\nssl.engine = \"enable\"\n"
	const weak, other = "ssl.openssl.ssl-conf-cmd = (\"Groups\" => \"P-256\")\n", "ssl.openssl.ssl-conf-cmd = (\"Curves\" => \"X25519\")\n"
	const lowest, ciphers = "ssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => \"TLSv1.2\")\n", "ssl.cipher-list = \"HIGH\"\n"
	port := func(address, text string) string {
		return "$SERVER[\"socket\"] == \"" + address + "\" {\n" + text + "}\n"
	}
	tryPorts(t, "/usr/sbin/lighttpd", "/etc/lighttpd/lighttpd.conf", map[string]portTest{
		"for all":               {on + weak, []string{"Groups P-256:443"}},
		"for all, with another": {on + weak + port(":8443", "server.tag = \"x\"\n"), []string{"Groups P-256:443 8443"}},
		"an empty block":        {on + weak + port(":8443", ""), []string{"Groups P-256:443 8443"}},
		"replaced for one":      {on + weak + port(":8443", other), []string{"Groups P-256:443", "Curves X25519:8443"}},
		"by another command":    {on + weak + port(":8443", lowest), []string{"Groups P-256:443", "MinProtocol TLSv1.2:8443"}},
		"added to": {on + weak + port(":8443", "ssl.openssl.ssl-conf-cmd += (\"MinProtocol\" => \"TLSv1.2\")\n"),
			[]string{"Groups P-256:443 8443", "MinProtocol TLSv1.2:8443"}},
		"ciphers are apart":  {on + ciphers + port(":8443", weak), []string{"HIGH:443 8443", "Groups P-256:8443"}},
		"one port only":      {weak + port(":8443", "ssl.engine = \"enable\"\n"), []string{"Groups P-256:8443"}},
		"no TLS on one":      {on + port(":80", "ssl.engine = \"disable\"\n"+weak), []string{"Groups P-256: no TLS"}},
		"for a site":         {on + "$HTTP[\"host\"] == \"a\" {\n" + weak + ciphers + "}\n", []string{"Groups P-256: ignored there", "HIGH: ignored there"}},
		"for all, in a port": {port(":8443", "global {\n"+on+weak+"}\n"), []string{"Groups P-256:443 8443"}},
		"two blocks":         {on + port(":8443", "server.tag = \"x\"\n") + port(":8443", weak), []string{"Groups P-256:8443"}},
		"else":               {on + port(":8443", weak) + "else " + port(":8444", other), []string{"Groups P-256:8443", "Curves X25519:8444"}},
		// Not tried.
		"this machine only":  {on + "server.bind = \"::1\"\n" + weak, []string{"Groups P-256:443 local"}},
		"the port not given": {"ssl.engine = \"enable\"\n" + weak, []string{"Groups P-256: not known"}},
		"else alone":         {port(":80", "") + "else {\n" + on + weak + "}\n", []string{"Groups P-256: not known"}},
	})
}

// Sites often share a file, and its settings count for each of them.
func TestSharedFile(t *testing.T) {
	t.Parallel()
	const a, b = "server { listen 443 ssl; server_name a; ", "server { listen 444 ssl; server_name b; "
	const nginx, caddy, apache = "/etc/nginx/nginx.conf", "/etc/caddy/Caddyfile", "/etc/apache2/apache2.conf"
	http := func(text string) string { return "events { }\nhttp { " + text + " }\n" }
	for name, test := range map[string]struct {
		program, main, config, shared string
		want                          []string
	}{
		"nginx":           {"/usr/sbin/nginx", nginx, http(a + "include shared; }" + b + "include shared; }"), "ssl_ciphers HIGH;", []string{"HIGH:443 444"}},
		"nginx, no TLS":   {"/usr/sbin/nginx", nginx, http("server { listen 80; include shared; }" + b + "include shared; }"), "ssl_ciphers HIGH;", []string{"HIGH:444"}},
		"nginx, replaced": {"/usr/sbin/nginx", nginx, http(a + "include shared; ssl_ciphers LOW; }" + b + "include shared; }"), "ssl_ciphers HIGH;", []string{"HIGH:444", "LOW:443"}},
		"nginx, one is local": {"/usr/sbin/nginx", nginx, http(a + "include shared; } server { listen 127.0.0.1:444 ssl; include shared; }"),
			"ssl_ciphers HIGH;", []string{"HIGH:443 444"}},
		"nginx, listen too": {"/usr/sbin/nginx", nginx, http("server { server_name a; include shared; } server { listen 444 ssl; include shared; }"),
			"listen 443 ssl; ssl_ciphers HIGH;", []string{"HIGH:443 444"}},
		"Apache": {"/usr/sbin/apache2", apache, "<VirtualHost *:443>\nSSLEngine on\nInclude shared\n</VirtualHost>\n<VirtualHost *:444>\nSSLEngine on\nInclude shared\n</VirtualHost>\n",
			"SSLCipherSuite HIGH\n", []string{"HIGH:443 444"}},
		"Caddy, in the site": {"/usr/bin/caddy", caddy, "a.test {\n import shared\n}\nb.test:444 {\n import shared\n}\n", "tls {\n curves x25519\n}\n", []string{"x25519:443 444"}},
		"Caddy, in its tls":  {"/usr/bin/caddy", caddy, "a.test {\n tls {\n  import shared\n }\n}\nb.test:444 {\n tls {\n  import shared\n }\n}\n", "curves x25519\n", []string{"x25519:443 444"}},
	} {
		root := t.TempDir()
		write(t, root, test.program, "")
		write(t, root, test.main, test.config)
		write(t, root, filepath.Dir(test.main)+"/shared", test.shared)
		if got := used(read(root)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q\nwant %q", name, got, test.want)
		}
	}
}

// Pieces made to import each other many times over are given up on, not followed for ever.
func TestCaddyManyImports(t *testing.T) {
	t.Parallel()
	text := &strings.Builder{}
	for i := range 10 {
		fmt.Fprintf(text, "(p%d) {\n%s curves x25519\n}\n", i, strings.Repeat(fmt.Sprintf(" import p%d\n", i+1), 200))
	}
	root := t.TempDir()
	write(t, root, "/usr/bin/caddy", "")
	write(t, root, "/etc/caddy/Caddyfile", text.String()+"a.test {\n tls {\n import p0\n }\n}\n")
	started := time.Now()
	if got := read(root); len(got) != 1 {
		t.Errorf("got %d settings, want 1", len(got))
	}
	if took := time.Since(started); took > 20*time.Second {
		t.Errorf("it took %s", took)
	}
}

// Two sites that add to one piece have two settings, which are told apart by their place.
func TestCaddyJoinedPlaces(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/usr/bin/caddy", "")
	write(t, root, "/etc/caddy/Caddyfile", "(part) {\n curves x25519\n}\n"+
		"a.test {\n tls {\n  import part\n  curves x25519mlkem768\n }\n}\n"+ // line 6
		"b.test {\n tls {\n  curves secp256r1\n  import part\n }\n}\n"+ // line 12
		"c.test {\n tls {\n  import part\n }\n}\n")
	got := []string{}
	for _, s := range read(root) {
		got = append(got, fmt.Sprint(s.Line, " ", s.Value))
	}
	if want := []string{"6 x25519 x25519mlkem768", "12 secp256r1 x25519", "2 x25519"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
