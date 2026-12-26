package serviceconf

import (
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// named gives what a program started like this in /srv was told of.
func named(program string, arguments []string) []string {
	settings := map[string]string{}
	for _, setting := range NamedSettings() {
		if setting.UsedBy(processreport.Program{Name: program}) {
			settings[setting.Name] = setting.Value(processreport.Start{Arguments: arguments, Folder: "/srv"})
		}
	}
	for _, starts := range NamedIn([]processreport.Process{{Program: "/bin/" + program, Settings: settings}}) {
		return starts[0].Files
	}
	return nil
}

// What each of these does was tried with the programs themselves (named.go).
func TestNamedOnCommandLine(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ line, want string }{
		{"nginx -c /a/n.conf", "/a/n.conf"},
		{"nginx -c/a/n.conf", "/a/n.conf"},
		{"nginx -qc /a/n.conf", "/a/n.conf"},
		{"nginx -c n.conf", ""}, // from a folder that is not known
		{"nginx -p /a -e /a/c.log", ""},
		{"nginx -c", ""},
		{"nginx", ""},
		{"haproxy -W -db -f /a/h.cfg -f /a/conf.d", "/a/h.cfg /a/conf.d"},
		{"haproxy -Ws -f h.cfg -p /run/h.pid -S /run/m.sock", "/srv/h.cfg"},
		{"haproxy -f /a.cfg -sf 12 13 -x /run/s -- b.cfg /c.cfg", "/a.cfg /srv/b.cfg /c.cfg"},
		{"haproxy -p -f /a.cfg", ""}, // "-f" is the value of -p
		{"haproxy -f", ""},
		{"envoy -c /e.yaml --service-node x", "/e.yaml"},
		{"envoy --config-path ./e.yaml", "/srv/e.yaml"},
		{"envoy --config-path=/e.yaml", ""},
		{"envoy --config-yaml {password:secret}", ""},
		{"envoy -c", ""},
		{"caddy run --environ --config /a/Caddyfile --adapter caddyfile", "/a/Caddyfile"},
		{"caddy run --config=site", "/srv/site"},
		{"caddy run -c/a/site", "/a/site"},
		{"caddy run -c /no --config /a/site", "/a/site"},
		{"caddy run --config -", ""},
		{"caddy run --config", "/srv/Caddyfile"},
		{"caddy run", "/srv/Caddyfile"},
		{"caddy run --config= --watch", "/srv/Caddyfile"},
		{"caddy run --pingback 127.0.0.1:1", "/srv/Caddyfile"},            // what "caddy start" runs
		{"caddy run --resume", "/srv/caddy/autosave.json /srv/Caddyfile"}, // what it saved
		{"caddy run -r --config /a/site", "/srv/caddy/autosave.json /a/site"},
		{"caddy file-server --listen :80", ""},
		{"caddy", ""},
		{"redis-server /a/r.conf --requirepass secret", "/a/r.conf"},
		{"redis-server r.conf", "/srv/r.conf"},
		{"redis-server --requirepass secret", ""},
		{"redis-server -", ""},
		{"redis-server", ""},
		{"valkey-server /a/v.conf", "/a/v.conf"},
		{"apache2 -d /a -f /a/a.conf -k start", "/a/a.conf"},
		{"httpd -DFOREGROUND -f/a/a.conf", "/a/a.conf"},
		{"httpd -f /no -f /a/a.conf", "/a/a.conf"},
		{"httpd -c -f/secret", ""}, // "-f/secret" is the value of -c
		{"httpd -f a.conf", ""},    // from its ServerRoot
		{"httpd -k start", ""},
		{"mosquitto -v -c /a/m.conf", "/a/m.conf"},
		{"mosquitto --config-file m.conf -d", "/srv/m.conf"},
		{"mosquitto --config-file=/a/m.conf", ""},
		{"mosquitto -p 1884", ""},
		{"stunnel /a/s.conf", "/a/s.conf"},
		{"stunnel4 s.conf", "/srv/s.conf"},
		{"stunnel -fd 3", ""},
		{"stunnel", ""},
		{"sshd -D -f /a/sshd", "/a/sshd"}, // before it has written its own text
		{"sshd -Df /a/sshd", "/a/sshd"},
		{"sshd -D", ""},
		{"traefik -c /a", ""},
	} {
		arguments := strings.Fields(test.line)
		if got := strings.Join(named(arguments[0], arguments), " "); got != test.want {
			t.Errorf("%s: got %q, want %q", test.line, got, test.want)
		}
	}
	// What the programs write over their command line.
	for _, test := range []struct {
		program   string
		arguments []string
		want      []string
	}{
		{"nginx", []string{"nginx: master process nginx -c /s/n.conf -g daemon off;"}, []string{"/s/n.conf"}},
		{"nginx", []string{"nginx: master process nginx -g daemon off; -c /s/n.conf"}, []string{"/s/n.conf"}},
		{"nginx", strings.Fields("nginx: master process /usr/local/sbin/nginx -c /s/n.conf"), []string{"/s/n.conf"}}, // FreeBSD
		{"nginx", []string{"nginx: worker process"}, nil},
		{"redis-server", []string{"redis-server *:6379"}, nil},
		{"redis-server", strings.Fields("redis-server: /usr/local/bin/redis-server 127.0.0.1:6379 (redis-server)"), nil}, // FreeBSD
		{"sshd", []string{"sshd: /usr/sbin/sshd -f /s/two -o LogLevel=ERROR [listener] 0 of 10-100 startups"}, []string{"/s/two"}},
		{"sshd", strings.Fields("sshd: /usr/sbin/sshd -D -f /s/two [listener] 0 of 10-100 startups"), []string{"/s/two"}}, // FreeBSD
		{"sshd", []string{"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"}, nil},
		{"sshd", []string{"sshd: somebody [priv]"}, nil},
		{"haproxy", []string{"haproxy", "-f", "/a folder/h.cfg"}, []string{"/a folder/h.cfg"}},
	} {
		if got := named(test.program, test.arguments); !slices.Equal(got, test.want) {
			t.Errorf("%q: got %q, want %q", test.arguments, got, test.want)
		}
	}
}

// The files of one start are one configuration, and only those that are there count.
func TestNamedLayouts(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, name := range []string{"/s/h.cfg", "/s/d/2.cfg", "/s/d/10.cfg", "/s/d/.x.cfg", "/s/d/a.txt", "/s/d/sub.cfg/x", "/etc/haproxy/haproxy.cfg", "/s/n.conf", "/s/d/n.conf"} {
		write(t, root, name, "word "+name+"\n")
	}
	settings := func(name, files string) processreport.Process {
		return processreport.Process{Program: "/opt/" + name, Settings: map[string]string{name: files}}
	}
	all := NamedIn([]processreport.Process{
		settings("haproxy -f", `["/s/h.cfg","/s/gone.cfg","/s/d"]`), settings("haproxy -f", `["/s/h.cfg","/s/gone.cfg","/s/d"]`),
		settings("haproxy -f", `["/s/gone.cfg"]`),
		settings("nginx -c", `["/s/n.conf"]`), settings("nginx -c", `["/s/d"]`), // nginx takes no folder
		settings("envoy -c", "not a list"), {Program: "/bin/sh"},
	})
	for _, test := range []struct {
		layout Layout
		want   [][]string
	}{
		{HAProxy, [][]string{{"/s/h.cfg", "/s/d/10.cfg", "/s/d/2.cfg"}}},
		{Nginx, [][]string{{"/s/n.conf"}}},
		{Envoy, nil},
	} {
		var got [][]string
		for _, layout := range all.Layouts(root, test.layout) {
			if !strings.HasPrefix(layout.Program, "/opt/") {
				t.Errorf("%s: the program is %q", layout.Name, layout.Program)
			}
			for _, config := range layout.Open(root) {
				files, inOrder := []string{}, []string{}
				config.Read(func(file string, _ []Line) { files = append(files, file) })
				for _, line := range layout.Open(root)[0].InOrder() {
					inOrder = append(inOrder, line.Path)
				}
				if !slices.Equal(files, inOrder) {
					t.Errorf("read as %q, and in order as %q", files, inOrder)
				}
				got = append(got, files)
			}
		}
		if !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %q, want %q", test.layout.Name, got, test.want)
		}
	}
	if got := Named(nil).Layouts(root, HAProxy); len(got) != 0 {
		t.Errorf("nothing was named: %v", got)
	}
}

// Apache's names start from its ServerRoot, wherever the file is, and which names it was
// started with is not known.
func TestNamedApache(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		usual, line string
		want        []string
	}{
		"as Debian built it":     {"/etc/apache2/apache2.conf", "", []string{"/etc/apache2/x.conf", "/s/a.conf"}},
		"as Red Hat built it":    {"/etc/httpd/conf/httpd.conf", "# ServerRoot /own\n", []string{"/etc/httpd/x.conf", "/s/a.conf"}},
		"with a line of its own": {"/etc/apache2/apache2.conf", "  serverroot \"/own/\"\n", []string{"/own/x.conf", "/s/a.conf"}},
		"nothing usual there":    {"/none", "", []string{"/s/x.conf", "/s/a.conf"}},
	} {
		root := t.TempDir()
		write(t, root, test.usual, "Listen 80\n")
		for _, folder := range []string{"/etc/apache2", "/etc/httpd", "/own", "/s"} {
			write(t, root, folder+"/x.conf", "Listen 81\n")
		}
		write(t, root, "/s/a.conf", test.line+"Include x.conf\n<IfDefine TLS>\nListen 443\n</IfDefine>\nDefine OFF\n<IfDefine !OFF>\nListen 444\n</IfDefine>\n")
		// Even where the unit is as the distribution has it, and defines nothing.
		write(t, root, "/run/systemd/system/x", "")
		write(t, root, "/usr/lib/systemd/system/httpd.service", "ExecStart=/usr/sbin/httpd -DFOREGROUND\n")
		start := Named{Apache.Name: {{Program: "/usr/sbin/httpd", Files: []string{"/s/a.conf"}}}}
		files, listens := []string{}, []string{}
		for _, layout := range start.Layouts(root, Apache) {
			for _, config := range layout.Open(root) {
				config.Read(func(file string, _ []Line) { files = append(files, file) })
			}
			for _, line := range layout.Open(root)[0].InOrder() {
				if line.Word == "listen" {
					listens = append(listens, line.Values[0])
				}
			}
		}
		if !slices.Equal(files, test.want) {
			t.Errorf("%s: read %q, want %q", name, files, test.want)
		}
		if want := []string{"81", "443"}; !slices.Equal(listens, want) {
			t.Errorf("%s: listens on %q, want %q", name, listens, want)
		}
	}
}

// The names of sites are read from the named files as well as from the usual ones.
func TestNamedWebHosts(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/etc/nginx/nginx.conf", "http { server { listen 443 ssl; server_name usual.example; } }")
	write(t, root, "/s/n.conf", "http { server { listen 443 ssl; server_name named.example; } }")
	write(t, root, "/s/caddy", "https://caddy.example:444 {\n}\n")
	write(t, root, "/s/caddy.json", `{"apps": {"http": {"servers": {"a": {"listen": [":449"], "routes": [{"match": [{"host": ["json.example"]}]}]}}}}}`)
	write(t, root, "/s/e.yaml", "static_resources:\n  listeners:\n  - address: { socket_address: { address: 0.0.0.0, port_value: 445 } }\n    filter_chains:\n    - filter_chain_match: { server_names: [\"envoy.example\"] }\n")
	start := func(file string) []NamedStart { return []NamedStart{{Program: "/p", Files: []string{file}}} }
	got := describe(WebHosts(root, Named{Nginx.Name: start("/s/n.conf"), Envoy.Name: start("/s/e.yaml"), Caddy.Name: append(start("/s/caddy"), start("/s/caddy.json")...)}))
	want := []string{"443: usual.example named.example", "444: caddy.example", "445: envoy.example", "449: json.example"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Whatever is on a command line, only full names that stand on it are kept.
func FuzzNamed(f *testing.F) {
	for _, line := range []string{"nginx: master process nginx -c /a -g x", "x -f /a -- /b", "x --config=/c -c", "x /r.conf --requirepass secret", "x -tc /a//b/../c", "sshd: x -f /a [listener] 0", "x --config-file /a"} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		arguments := strings.Split(line, " ")
		for _, option := range namedOptions {
			for _, file := range named(option.programs[0], arguments) {
				if !path.IsAbs(file) {
					t.Errorf("%s: %q is not a full name", option.service, file)
				}
				// The end of a name is as written, unless it is "." or has "..".
				if last := path.Base(file); last != "/" && file != "/srv" && !strings.Contains(line, "..") && strings.ToValidUTF8(line, "") == line && !strings.Contains(line, last) {
					t.Errorf("%s: %q is not in %q", option.service, file, line)
				}
			}
		}
	})
}

// The certificates and site names of a running Traefik, from the settings file it found.
func TestNamedTraefik(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/traefik.yml", "entryPoints:\n  s:\n    address: :8443\nproviders:\n  file:\n    filename: dyn.yml\n")
	write(t, root, "/srv/dyn.yml", "http:\n  routers:\n    a:\n      rule: Host(`a.example`)\ntls:\n  certificates:\n    - certFile: /c/a.pem\n      keyFile: /c/a.key\n")
	run := processreport.Process{Program: "/traefik", Settings: map[string]string{TraefikFolders: `{"look":["/"],"started":"/srv"}`}}
	named := NamedIn([]processreport.Process{run, run, {Program: "/bin/sh"}})
	if len(named.Traefiks()) != 1 {
		t.Fatalf("%d copies, want one", len(named.Traefiks()))
	}
	if got, want := named.Traefiks()[0].Read(root).Certificates(), []NamedCertificate{{"/srv/dyn.yml", "/c/a.pem", "/c/a.key"}}; !slices.Equal(got, want) {
		t.Errorf("certificates: got %v, want %v", got, want)
	}
	if got, want := WebHosts(root, named), []WebPort{{Port: 8443, Names: []string{"a.example"}, Skipped: []string{}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("sites: got %+v, want %+v", got, want)
	}
	if got := WebHosts(root, nil); len(got) != 0 {
		t.Errorf("sites with nothing running: %+v", got)
	}
}
