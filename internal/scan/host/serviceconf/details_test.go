package serviceconf

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestSplitLine: comments, quotes and separators.
func TestSplitLine(t *testing.T) {
	for _, c := range []struct {
		line    string
		several bool
		want    []string
	}{
		{"  Word value ;", false, []string{"word", "value"}}, {"a\t1\t# note", false, []string{"a", "1"}},
		{"a 1 # note", false, []string{"a", "1"}}, {"a 1#2", false, []string{"a", "1#2"}}, {" # note", false, []string{""}}, {"", false, []string{""}},
		{"a = 'x', \"y\"", false, []string{"a", "x", "y"}}, {"a=x,y z", false, []string{"a", "x,y", "z"}}, {"a=x,y z", true, []string{"a", "x", "y", "z"}},
		{"ssl_cert = </a", false, []string{"ssl_cert", "/a"}}, {"Alone", false, []string{"alone"}},
	} {
		word, values := splitLine(c.line, c.several)
		if got := append([]string{word}, values...); !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.line, got, c.want)
		}
	}
}

// TestExpand: which files an include line names.
func TestExpand(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"/etc/s/main", "/etc/s/d/b.cnf", "/etc/s/d/a.cnf", "/etc/s/d/a.cnf.bak", "/etc/s/d/.hidden.cnf", "/etc/s/d/sub.cnf/x"} {
		write(t, root, name, "")
	}
	layout := Layout{Files: []File{{Glob: "/etc/s/main"}}, FolderFiles: ".cnf"}
	config := layout.Open(root)[0]
	for value, want := range map[string][]string{
		"d":              {"/etc/s/d/.hidden.cnf", "/etc/s/d/a.cnf", "/etc/s/d/b.cnf"},
		"d/a.*":          {"/etc/s/d/a.cnf", "/etc/s/d/a.cnf.bak"},
		"d/?hidden.cnf":  {},
		"d/.h*":          {"/etc/s/d/.hidden.cnf"},
		"/etc/s/../none": {"/etc/none"},
		"$name/x":        nil,
	} {
		if got := config.Expand(value); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", value, got, want)
		}
	}
	layout.FolderFiles = ""
	if got := layout.Open(root)[0].Expand("d"); len(got) != 4 {
		t.Errorf("every file: %q", got)
	}
}

// TestFolderFiles: MySQL reads only *.cnf of a folder (seen with
// my_print_defaults); PostgreSQL and Mosquitto only *.conf, as they document.
func TestFolderFiles(t *testing.T) {
	for _, c := range []struct {
		layout           Layout
		main, text, name string
	}{
		{MariaDB, "/etc/my.cnf", "[mysqld]\n!includedir /etc/more\n", "x.cnf"},
		{PostgreSQL, "/var/lib/pgsql/data/postgresql.conf", "include_dir = '/etc/more'\n", "x.conf"},
		{Mosquitto, "/etc/mosquitto/mosquitto.conf", "include_dir /etc/more\n", "x.conf"},
	} {
		root := t.TempDir()
		write(t, root, c.main, c.text)
		write(t, root, "/etc/more/"+c.name, "[mysqld]\nused 1\n")
		write(t, root, "/etc/more/"+c.name+".bak", "[mysqld]\nold 1\n")
		got := strings.Join(readAll(root, c.layout), "; ")
		if !strings.Contains(got, "used 1") || strings.Contains(got, "old 1") {
			t.Errorf("%s: %s", c.layout.Name, got)
		}
	}
}

// TestIncludeLimits: a chain of files is followed so far and no further.
func TestIncludeLimits(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 20; i++ {
		write(t, root, "/etc/s/"+strconv.Itoa(i), "n "+strconv.Itoa(i)+"\ninclude "+strconv.Itoa(i+1)+"\n")
	}
	layout := Layout{Files: []File{{Glob: "/etc/s/0"}}, Include: []string{"include"}}
	if got := readAll(root, layout); len(got) != maxIncludeDepth+1 {
		t.Errorf("read %d files", len(got))
	}
	many := t.TempDir()
	write(t, many, "/etc/s/0", "include d/*\n")
	for i := 0; i < maxFiles+5; i++ {
		write(t, many, "/etc/s/d/"+strconv.Itoa(i), "n 1\n")
	}
	if got := readAll(many, layout); len(got) != maxFiles-1 {
		t.Errorf("read %d of many files", len(got))
	}
}

func TestMacros(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/m", "DIR = /etc\nDIR = /later\nDIR_TLS = DIR/tls\nEMPTY =\nlower = /x\nNO_VALUE\na = DIR_TLS/c DIR/d\nb = EMPTY/e NOPE/f AB/g\n")
	got := readAll(root, Layout{Files: []File{{Glob: "/m"}}, Macros: true})
	want := []string{"m: dir /etc", "m: dir /later", "m: dir_tls /etc/tls", "m: empty", "m: lower /x", "m: no_value", "m: a /etc/tls/c /etc/d", "m: b AB/g"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestBlockTags(t *testing.T) {
	for line, want := range map[string][]string{"<a b >": {"a", "b"}, "<a>": {"a"}, "<A \"x y\">": {"a", "x", "y"}, "a >": nil} {
		word, values := splitLine(line, false)
		opens, name, args, closes := blockMark(BlocksTags, word, values)
		if opens != (want != nil) || closes || opens && !slices.Equal(append([]string{name}, args...), want) {
			t.Errorf("%q: %v %q %q", line, opens, name, args)
		}
	}
	if opens, _, _, closes := blockMark(BlocksBraces, "a{", []string{"b"}); opens || closes {
		t.Error("a brace inside a line opened a block")
	}
}

// TestNginxSites: which servers take TLS. Settings on one line, a shared port
// and hidden files were tried with nginx 1.30.
func TestNginxSites(t *testing.T) {
	for name, c := range map[string]struct {
		http string // what is in http { }
		want []string
	}{
		"one line":               {"server { listen 443 ssl; server_name a.test; }", []string{"443: a.test"}},
		"a comment after ;":      {"server {\nlisten 443 ssl;# x\nserver_name a.test;\n}", []string{"443: a.test"}},
		"another's ssl":          {"server { listen 443; server_name b.test; }\nserver { listen *:443 ssl; server_name a.test; }", []string{"443: b.test a.test"}},
		"another address's":      {"server { listen 192.0.2.1:443; server_name b.test; }\nserver { listen 443 ssl; server_name a.test; }", []string{"443: a.test"}},
		"ssl on":                 {"server { listen 443; ssl on; server_name a.test; }\nserver { listen 444; ssl off; }", []string{"443: a.test"}},
		"ssl on for all":         {"ssl on; server { listen 443; server_name a.test; }", []string{"443: a.test"}},
		"QUIC and two addresses": {"server { listen 443 quic; listen [::]:443 quic; listen 80; server_name a.test; }", []string{"443: a.test"}},
		"ports in order":         {"server { listen 8443 ssl; listen 443 ssl; }", []string{"443: ", "8443: "}},
		"not a TLS port": {"server { listen; listen 0 ssl; listen 65536 ssl; listen 192.0.2.1:0 ssl; listen 192.0.2.1:65536 ssl; listen a:b ssl; listen unix:/a:443 ssl; listen 443 deferred; ssl; }",
			[]string{}},
		"no port":           {"server { listen 192.0.2.1 ssl; listen [::1] ssl; }", []string{"80: "}},
		"a block in http":   {"upstream { listen 443 ssl; }", []string{}},
		"names in a deeper": {"server { listen 443 ssl; location / { server_name no.test; } }", []string{"443: "}},
	} {
		root := t.TempDir()
		write(t, root, "/etc/nginx/nginx.conf", "listen 1 ssl;\nserver { listen 2 ssl; }\nhttp { include hidden/*; "+c.http+"\n}")
		write(t, root, "/etc/nginx/hidden/.x", "server { listen 3 ssl; }")
		if got := describe(WebHosts(root)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// TestApacheSites: which virtual hosts take TLS, as Apache 2.4.72 does.
func TestApacheSites(t *testing.T) {
	const names = "ServerName a.test\n"
	host := func(port, text string) string {
		return "<VirtualHost *:" + port + ">\n" + names + text + "\n</VirtualHost>\n"
	}
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"443 by itself":     {host("443", ""), []string{"443: a.test"}},
		"443 switched off":  {"Listen 443 https\n" + host("443", "SSLEngine off"), []string{}},
		"443 as plain HTTP": {"Listen 443 http\n" + host("443", ""), []string{}},
		"Listen ... https":  {"Listen 192.0.2.1:8443 HTTPS\n" + host("8443", ""), []string{"8443: a.test"}},
		"Listen alone":      {"Listen 443\nListen 8443\nListen\n" + host("8443", ""), []string{}},
		"for all":           {"SSLEngine On\n" + host("8443", "") + host("8444", "SSLEngine off"), []string{"8443: a.test"}},
		"inside IfModule":   {"<IfModule mod_ssl.c>\n" + host("8443", "<IfModule x>\nServerAlias b.test\nSSLEngine on\n</IfModule>") + "</IfModule>\n", []string{"8443: a.test b.test"}},
		"with a scheme":     {"<VirtualHost *:443>\nServerName https://a.test:443\nServerAlias b.test:x [::1]\n</VirtualHost>\n", []string{"443: a.test | skipped: a name that is not a host name; an IP address, which cannot be sent as a name"}},
		"odd ports":         {"<VirtualHost *:0 *:65536 *:x * *:8444 b:8444 *:8443>\nSSLEngine on\n</VirtualHost>\n", []string{"8443: ", "8444: "}},
		"no value":          {host("8443", "SSLEngine"), []string{}},
	} {
		root := t.TempDir()
		write(t, root, "/etc/apache2/apache2.conf", c.text)
		if got := describe(WebHosts(root)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestCaddySites(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"three names":        {"a.test, b.test, c.test {\n}\n", []string{"443: a.test b.test c.test"}},
		"over several lines": {"a.test, # first\nhttps://b.test:8443,\nc.test {\n}\n", []string{"443: a.test c.test", "8443: b.test"}},
		"pieces":             {"(one) {\nx\n}\n&(two) {\nx\n}\n", []string{}},
		"a path":             {"a.test/api {\n}\n", []string{"443: a.test"}},
		"odd ports":          {"a.test:0 {\n}\nb.test:65536 {\n}\nc.test:x {\n}\n", []string{}},
		"https_port":         {"{\nhttps_port\nhttps_port 0\nhttps_port 65536\nhttps_port x\n}\na.test {\nx\nhttps_port 5\n}\nb.test {\n}", []string{"443: a.test b.test"}},
		"plain HTTP":         {"{\nhttp_port 8080\n}\na.test:8080 {\n}\nb.test:80 {\n}\nhttps://c.test:8080 {\n}\n", []string{"80: b.test", "8080: c.test"}},
		"port 80":            {"a.test:80, a.test:81 {\n}\n:80 {\n}\n", []string{"81: a.test"}},
		"https_port deeper":  {"{\nservers {\nhttps_port 5\n}\n}\na.test {\n}\n", []string{"443: a.test"}},
	} {
		root := t.TempDir()
		write(t, root, "/etc/caddy/Caddyfile", c.text)
		if got := describe(WebHosts(root)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// TestHAProxySites: rules on the name sent. Converters and "-m end" were tried
// with HAProxy 3.0.5 and 3.4.4.
func TestHAProxySites(t *testing.T) {
	const pattern = " | skipped: a name that is a regular expression"
	for name, c := range map[string]struct {
		text string // after "frontend f"
		want []string
	}{
		"a converter":        {"bind :443 ssl\t# note\nacl a ssl_fc_sni,lower -i a.test\n", []string{"443: a.test"}},
		"how to compare":     {"bind :443 ssl\nacl a ssl_fc_sni -m end .a.test\nacl b ssl_fc_sni_reg ^b\nacl c ssl_fc_sni -m beg www\nacl d ssl_fc_sni_sub shop\n", []string{"443: a.test" + pattern}},
		"a file of patterns": {"bind :443 ssl\nacl a ssl_fc_sni -i -f /names -m str a.test\nacl b ssl_fc_sni -f\nacl c ssl_fc_sni -m\n", []string{"443: a.test"}},
		"passed on unopened": {"bind :443\nbind :444,:445\nuse_backend b if { req.ssl_sni -i a.test }\nuse_backend c if { req_ssl_sni b.test }\n", []string{"443: a.test b.test", "444: a.test b.test", "445: a.test b.test"}},
		"not a fetch":        {"bind :443 ssl\nacl a src_fc_sni a.test\nacl b ssl_fc_sni unless b.test\nacl c _x c.test\n", []string{"443: "}},
		"odd ports":          {"bind\nbind 443 ssl\nbind :0,:65536,:x,:1-2,/run/s ssl\nbind :443,*:444 ssl crt-list\n", []string{"443: ", "444: "}},
		"the next section":   {"bind :443 ssl\nlisten l\nbind :444 ssl\nacl a ssl_fc_sni a.test\nbackend b\nbind :445 ssl\n", []string{"443: ", "444: a.test"}},
		"a list elsewhere":   {"bind :443 ssl crt-list list\nbind :444 ssl crt-list /none\n", []string{"443: ", "444: "}},
	} {
		root := t.TempDir()
		write(t, root, "/etc/haproxy/haproxy.cfg", "bind :1 ssl\nfrontend f\n"+c.text)
		write(t, root, "/list", "/a.pem no.test\n")
		if got := describe(WebHosts(root)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestTraefikAndEnvoyDetails(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/traefik/traefik.toml", "address = \"0.0.0.0:8443/tcp\"\n  address = \":8443\"\naddress = \"8444\"\naddress = \":0\"\naddress = \":65536\"\naddress = \":x\"\nfilename = \"/srv/one.toml\"\nfilename = \"/srv/none\"\n")
	write(t, root, "/srv/one.toml", "Host(`one.test`)\nrule = \"Host(\\\"two.test\\\")\"")
	write(t, root, "/etc/traefik/conf.d/a.JSON", "Host(`a.test`)")
	write(t, root, "/etc/traefik/conf.d/a.bak", "Host(`old.test`)")
	write(t, root, "/etc/traefik/conf.d/folder.yml/x", "")
	write(t, root, "/etc/envoy/envoy.yaml", "port_value: 9443\nport_value: 9443\nport_value: 0\nport_value: 65536\nport_value: 99999999999999999999\n  server_names:\n  # note\n\n  - a.test\n  - \"b.test\" # note\n  other:\n  - no.test\n  server_names:\n- no.test\n")
	want := []string{"8443: one.test two.test a.test", "9443: a.test b.test"}
	if got := describe(WebHosts(root)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// Names with no port give nothing, and nor do names with no main file.
	for _, name := range []string{"/etc/traefik/traefik.yml", "/etc/envoy/envoy.yaml", "/etc/traefik/dynamic/x.yml"} {
		root := t.TempDir()
		write(t, root, name, "Host(`a.test`)\nserver_names: [a.test]\n")
		if got := WebHosts(root); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	root = t.TempDir()
	write(t, root, "/etc/traefik/traefik.yml", "address: :443\n")
	for i := 0; i < maxProxyFiles+5; i++ {
		write(t, root, "/etc/traefik/dynamic/"+strconv.Itoa(1000+i)+".yml", "")
	}
	if got := proxyFolder(root, "/etc/traefik/dynamic"); len(got) != maxProxyFiles {
		t.Errorf("%d files", len(got))
	}
}

func TestMergeAndNames(t *testing.T) {
	p := WebPort{Port: 443, Names: []string{"a.test"}, Skipped: []string{"x"}}
	p.Merge(WebPort{Names: []string{"b.test", "a.test"}, Skipped: []string{"x", "y"}})
	if !reflect.DeepEqual(p, WebPort{Port: 443, Names: []string{"a.test", "b.test"}, Skipped: []string{"x", "y"}}) {
		t.Errorf("%+v", p)
	}
	for name, want := range map[string][2]string{
		"": {}, "_": {}, `""`: {}, ".": {}, "A.Test.": {"a.test", ""}, "[::1]": {"", "an IP address, which cannot be sent as a name"}, "a/b": {"", "a name that is not a host name"},
	} {
		if usable, why := usableName(name); usable != want[0] || why != want[1] {
			t.Errorf("%q: %q, %q", name, usable, why)
		}
	}
}

// javaNames are the names in testStore's keystore, as describe gives them. Its
// password is "changeit".
const javaNames = " shop.example.com blog.example.com"

func TestJettyDetails(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"the module alone":   {map[string]string{"start.ini": "--module=http, https\n"}, []string{"8443: "}},
		"the port alone":     {map[string]string{"start.ini": " jetty.ssl.port = 7443 \nno value\n"}, []string{"7443: "}},
		"the store alone":    {map[string]string{"start.ini": "jetty.sslContext.keyStorePath=etc/keystore.p12\n"}, []string{"8443: "}},
		"commented out":      {map[string]string{"start.ini": "#--module=ssl\n--module=http\n"}, nil},
		"odd port":           {map[string]string{"start.ini": "jetty.ssl.port=65536\n"}, []string{"8443: "}},
		"port zero":          {map[string]string{"start.ini": "jetty.ssl.port=0\n"}, []string{"8443: "}},
		"not a port":         {map[string]string{"start.ini": "jetty.ssl.port=x\n"}, []string{"8443: "}},
		"the usual store":    {map[string]string{"start.d/ssl.ini": "--add-modules=ssl\njetty.sslContext.keyStorePassword=changeit\n"}, []string{"8443:" + javaNames}},
		"the key's password": {map[string]string{"start.d/ssl.ini": "--module=ssl\njetty.sslContext.keyStorePassword=x\njetty.sslContext.keyManagerPassword=changeit\n"}, []string{"8443:" + javaNames}},
		"a full path":        {map[string]string{"start.ini": "--modules=ssl\njetty.sslContext.keyStorePath=/srv/store\njetty.sslContext.keyStorePassword=changeit\n"}, []string{"8443:" + javaNames}},
		"the last file":      {map[string]string{"start.d/b.ini": "jetty.ssl.port=2\n", "start.d/a.ini": "jetty.ssl.port=1\n", "start.d/c.txt": "jetty.ssl.port=3\n", "start.d/d.ini/x": ""}, []string{"2: "}},
	} {
		root := t.TempDir()
		for _, store := range []string{"/base/etc/keystore.p12", "/srv/store"} {
			write(t, root, store, string(testStore(t)))
		}
		for file, text := range c.files {
			write(t, root, "/base/"+file, text)
		}
		got := JettyPorts(root, "/base")
		if (got == nil) != (c.want == nil) || got != nil && !reflect.DeepEqual(describe(got), c.want) {
			t.Errorf("%s: %q, want %q", name, describe(got), c.want)
		}
	}
	if JettyPorts(t.TempDir(), "") != nil {
		t.Error("no folder gave a port")
	}
}

// TestDeobfuscateBeyondASCII: a byte outside ASCII is "U" and four digits:
// its value times 256, plus its mirror's, in base 36.
func TestDeobfuscateBeyondASCII(t *testing.T) {
	number := strconv.FormatInt(0xC3*256+0xA9, 36) // "é" is C3 A9
	mirror := strconv.FormatInt(0xA9*256+0xC3, 36)
	pad := func(s string) string { return "U" + strings.Repeat("0", 4-len(s)) + s }
	if got, ok := deobfuscate(pad(number) + pad(mirror)); got != "é" || !ok {
		t.Errorf("%q, %v", got, ok)
	}
	for _, bad := range []string{"", "U", "U123", "U12.4", "123", "12.4"} {
		if got, ok := deobfuscate(bad); ok {
			t.Errorf("%q: %q", bad, got)
		}
	}
}

func TestTomcatDetails(t *testing.T) {
	const store = `keystoreFile="conf/site.p12" keystorePass="changeit"`
	for name, c := range map[string]struct {
		xml  string
		want []string
	}{
		"catalina.base":   {`<Connector port="443" SSLEnabled="TRUE" keystoreFile="${catalina.base}/conf/site.p12" keystorePass="changeit"/>`, []string{"443:" + javaNames}},
		"another folder":  {`<Connector port="443" SSLEnabled="true" keystoreFile="${other}/conf/site.p12" keystorePass="changeit"/>`, []string{"443: "}},
		"odd ports":       {`<Connector port="0" SSLEnabled="true"/><Connector port="65536" SSLEnabled="true"/><Connector port="-1" SSLEnabled="true"/><Connector SSLEnabled="true"/>`, []string{}},
		"plain after TLS": {`<S><Connector port="443" SSLEnabled="true"/><Connector port="80" ` + store + `><SSLHostConfig hostName="no.test"><Certificate certificateKeystoreFile="conf/site.p12" certificateKeystorePassword="changeit"/></SSLHostConfig></Connector></S>`, []string{"443: "}},
		"outside":         {`<S><Connector port="443" SSLEnabled="true"></Connector><SSLHostConfig hostName="no.test"/></S>`, []string{"443: "}},
		"the default":     {`<Connector port="443" SSLEnabled="true"><SSLHostConfig hostName="_default_"/></Connector>`, []string{"443: "}},
		"a fault":         {`<S><Connector port="443" SSLEnabled="true"/>&nbsp;&own;<Connector port=444 SSLEnabled="true"/><`, []string{"443: ", "444: "}},
	} {
		if got := describe(TomcatPorts(tomcatBase(t, c.xml), "/srv/tomcat")); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// TestSpringBootOrder: a place nearer the program's folder wins over the jar,
// whichever kind of file it is; in one place, properties win over YAML.
func TestSpringBootOrder(t *testing.T) {
	port := func(n string) string { return "server.port=" + n + "\n" }
	yaml := func(n string) string { return "server:\n  port: " + n + "\n" }
	for name, c := range map[string]struct {
		jar, beside, config map[string]string // file name -> text
		want                string
	}{
		"beside wins over the jar's YAML": {jar: map[string]string{"yml": yaml("1")}, beside: map[string]string{"properties": port("2")}, want: "2: "},
		"properties win over YAML":        {beside: map[string]string{"yml": yaml("1"), "yaml": yaml("3"), "properties": port("2")}, want: "2: "},
		"config wins":                     {beside: map[string]string{"properties": port("1")}, config: map[string]string{"yaml": yaml("2")}, want: "2: "},
		"a profile's document":            {beside: map[string]string{"properties": port("2") + "#---\nspring.config.activate.on-profile=dev\n" + port("1")}, want: "2: "},
		"another such":                    {beside: map[string]string{"properties": port("2") + "!---\r\n" + port("1")}, want: "2: "},
		"comments":                        {beside: map[string]string{"properties": " server.port : 2\n#server.port=1\n!server.port=1\n=x\nword\n"}, want: "2: "},
		"a list in YAML":                  {beside: map[string]string{"yml": "---\n\"server\": # note\n\tx\n  list:\n  - port: 1\n  #port: 1\n  word\n  port: '2' # note\nother:\n  port: 3\n---\nserver.port: 1\n"}, want: "2: "},
	} {
		inside := map[string][]byte{}
		for kind, text := range c.jar {
			inside["application."+kind] = []byte(text)
		}
		root := springJar(t, inside)
		for kind, text := range c.beside {
			write(t, root, "/srv/app/application."+kind, text)
		}
		for kind, text := range c.config {
			write(t, root, "/srv/app/config/application."+kind, text)
		}
		// The store is set where nothing replaces it.
		write(t, root, "/srv/app/config/application.properties", "server.ssl.key-store=${STORE}\n")
		if got := describe(SpringBootPorts(root, "/srv/app/app.jar")); !reflect.DeepEqual(got, []string{c.want}) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestSpringBootStore(t *testing.T) {
	for name, c := range map[string]struct{ settings, want string }{
		"a default path":       {"server.ssl.key-store=${STORE:/srv/app/a b.p12}\nserver.ssl.key-store-password=changeit\n", "8080:" + javaNames},
		"the key's password":   {"server.ssl.key-store=file:a b.p12\nserver.ssl.key-store-password=x\nserver.ssl.key-password=changeit\n", "8080:" + javaNames},
		"a file not there":     {"server.ssl.key-store=none\n", "8080: "},
		"not in the jar":       {"server.ssl.key-store=classpath:/none\n", "8080: "},
		"a store and a bundle": {"server.ssl.key-store=a b.p12\nserver.ssl.key-store-password=changeit\nserver.ssl.bundle=b\nspring.ssl.bundle.jks.b.keystore.location=none\n", "8080: "},
		"an unknown bundle":    {"server.ssl.bundle=${B}\n", "8080: "},
		"odd ports":            {"server.port=0\nserver.ssl.key-store=x\n", ""}, "a port too high": {"server.port=65536\nserver.ssl.key-store=x\n", ""}, "no port": {"server.port=x\nserver.ssl.key-store=x\n", ""},
	} {
		root := springJar(t, nil)
		write(t, root, "/srv/app/a b.p12", string(testStore(t)))
		write(t, root, "/srv/app/application.properties", c.settings)
		if got := strings.Join(describe(SpringBootPorts(root, "/srv/app/app.jar")), ""); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// A quoted YAML value may hold what elsewhere starts a comment.
	settings := map[string]string{}
	readSettings(settings, "application.yml", "a: 'x #y' # z\nb: \"open\nc: \"\"\n")
	if !reflect.DeepEqual(settings, map[string]string{"a": "x #y", "b": "open", "c": ""}) {
		t.Errorf("YAML: %q", settings)
	}
	for text, want := range map[string]string{" a ": "a", "": "z", "${A}": "z", "${A:}": "z", "${A:${B}}": "z", "x${A}": "z", "${A:b}": "b"} {
		if got := settingValue(text, "z"); got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}

func TestQuarkusDetails(t *testing.T) {
	const store = "quarkus.http.ssl.certificate.key-store-file="
	for name, c := range map[string]struct{ jar, beside, want string }{
		"file:":              {store + "file:/srv/q/store.p12\nquarkus.http.ssl.certificate.key-store-password=changeit\n", "", "8443:" + javaNames},
		"the key's password": {store + "store.p12\nquarkus.http.ssl.certificate.key-store-password=x\nquarkus.http.ssl.certificate.key-store-key-password=changeit\n", "", "8443:" + javaNames},
		"JKS, and beside":    {"quarkus.tls.key-store.jks.path=store.p12\n", "quarkus.tls.key-store.jks.password=changeit\n", "8443:" + javaNames},
		"an unknown file":    {store + "${STORE}\n", "", "8443: "},
		"port 0":             {store + "x\n", "quarkus.http.ssl-port=0\n", ""}, "a port too high": {store + "x\n", "quarkus.http.ssl-port=65536\n", ""},
	} {
		root := t.TempDir()
		write(t, root, "/srv/q/store.p12", string(testStore(t)))
		zipAt(t, root, "/srv/q/app/quarkus-run.jar", map[string]string{"application.properties": c.jar})
		write(t, root, "/srv/q/app/config/application.properties", c.beside)
		if got := strings.Join(describe(QuarkusPorts(root, "/srv/q/app/quarkus-run.jar")), ""); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if got := profileSettings(map[string]string{"a": "1", "%prod.a": "2", "%dev.a": "3", "b": "4"}); !reflect.DeepEqual(got, map[string]string{"a": "2", "b": "4"}) {
		t.Errorf("profiles: %q", got)
	}
}

func TestWildFlyDetails(t *testing.T) {
	const listener = `<https-listener socket-binding="https" ssl-context="c"/>`
	elytron := func(store, port string) string {
		return `<s>` + store + `<key-manager name="m" key-store="k"/><server-ssl-context name="c" key-manager="m"/>` + listener + `<socket-binding name="https" port="` + port + `"/></s>`
	}
	const file = `<file path="application.keystore" relative-to="jboss.server.config.dir"/>`
	store := func(password, file string) string {
		return `<key-store name="k"><credential-reference clear-text="` + password + `"/>` + file + `</key-store>`
	}
	for name, c := range map[string]struct {
		xml  string
		want []string
	}{
		"as usual":              {elytron(store("changeit", file), "${p:7443}"), []string{"7443:" + javaNames}},
		"a password's default":  {elytron(store("${env.P:changeit}", file), "7443"), []string{"7443:" + javaNames}},
		"masked":                {elytron(store("MASK-changeit", file), "7443"), []string{"7443: "}},
		"no password":           {elytron(store("", file), "7443"), []string{"7443: "}},
		"no file":               {elytron(store("changeit", ""), "7443"), []string{"7443: "}},
		"no store":              {elytron("", "7443"), []string{"7443: "}},
		"a full path":           {elytron(store("changeit", `<file path="/srv/w/configuration/application.keystore"/>`), "7443"), []string{"7443:" + javaNames}},
		"relative to a path":    {elytron(store("changeit", `<file path="application.keystore" relative-to="/srv/w/configuration"/>`), "7443"), []string{"7443:" + javaNames}},
		"relative to nothing":   {elytron(store("changeit", `<file path="application.keystore"/>`), "7443"), []string{"7443: "}},
		"relative to a mystery": {elytron(store("changeit", `<file path="application.keystore" relative-to="x"/>`), "7443"), []string{"7443: "}},
		"after the store":       {elytron(store("changeit", file)+`<file path="none"/><credential-reference clear-text="x"/><keystore path="none"/>`, "7443"), []string{"7443:" + javaNames}},
		"after a realm":         {`<s><security-realm name="r"><keystore path="application.keystore" relative-to="jboss.server.config.dir" keystore-password="changeit"/></security-realm><keystore path="x"/><https-listener socket-binding="b" security-realm="r"/><socket-binding name="b" port="1"/></s>`, []string{"1:" + javaNames}},
		"port 0":                {elytron("", "0"), []string{}}, "too high": {elytron("", "65536"), []string{}}, "unknown": {elytron("", "${p}"), []string{}},
		"a fault": {strings.TrimSuffix(elytron("", "7443"), "</s>") + `&own;&nbsp;<x y=1`, []string{"7443: "}},
	} {
		root := t.TempDir()
		write(t, root, "/srv/w/configuration/application.keystore", string(testStore(t)))
		write(t, root, "/srv/w/configuration/standalone.xml", c.xml)
		if got := describe(WildFlyPorts(root, "/srv/w")); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if WildFlyPorts(t.TempDir(), "") != nil || WildFlyPorts(t.TempDir(), "/none") != nil {
		t.Error("no folder gave a port")
	}
}

// TestNotReadable: a folder in a file's place cannot be read, and gives nothing.
func TestNotReadable(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"/etc/nginx/nginx.conf", "/etc/traefik/traefik.yml", "/w/configuration/standalone.xml", "/w/conf/server.xml", "/w/start.ini", "/w/application.properties", "/w/w.jar"} {
		write(t, root, name+"/x", "")
	}
	if len(WebHosts(root)) != 0 || WildFlyPorts(root, "/w") != nil || TomcatPorts(root, "/w") != nil || JettyPorts(root, "/w") != nil ||
		SpringBootPorts(root, "/w/w.jar") != nil || QuarkusPorts(root, "/w/w.jar") != nil {
		t.Error("a folder gave a port")
	}
}
