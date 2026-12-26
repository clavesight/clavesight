//go:build !windows

package servicesettings

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// What each command line was seen to do is in started.go. The three values are
// --configFile's, the folder's and the file's.
func TestTraefikCommandLine(t *testing.T) {
	t.Parallel()
	both := map[string]string{"TRAEFIK_PROVIDERS_FILE_DIRECTORY": "/vd", "TRAEFIK_PROVIDERS_FILE_FILENAME": "v.yml"}
	for _, test := range []struct {
		line      string
		variables map[string]string
		want      string
	}{
		{"traefik --providers.file.directory=/d", nil, "|/d|"},
		{"traefik --providers.file.directory /d", nil, "|/d|"},
		{"traefik -providers.file.directory=/d", nil, "|/d|"},
		{"traefik traefik --Providers.File.Directory=/d --api", nil, "|/d|"},
		{"traefik --providers.file.filename=a/b.yml", nil, "||/srv/a/b.yml"},
		{"traefik --providers.file.filename=/a.yml --providers.file.filename=/b.yml", nil, "||/b.yml"},
		{"traefik --providers.file.filename=/a.yml --providers.file.directory=/d", nil, "|/d|/a.yml"},
		{"traefik --configFile=/t.yml --providers.file.directory=/d", nil, "/t.yml|/d|"},
		{"traefik --configfile t.yml", nil, "/srv/t.yml||"},
		{"traefik --providers.file.directory", nil, "||"},
		{"traefik --providers.file.directory=", nil, "||"},
		{"traefik providers.file.directory=/d", nil, "||"},
		{"traefik --providers.file.directoryx=/d --providers.docker --acme.password=secret", nil, "||"},
		{"", nil, "||"},
		{"traefik", both, "|/vd|/srv/v.yml"},
		{"traefik traefik", both, "|/vd|/srv/v.yml"},
		{"traefik --api", both, "||"}, // one option, and no variable counts
		{"traefik --configFile=/t.yml", both, "/t.yml||"},
		{"traefik --providers.file.filename=/a.yml", both, "||/a.yml"},
	} {
		got := []string{}
		for _, setting := range (Collector{}).StartSettings() {
			start := processreport.Start{Arguments: strings.Fields(test.line), Folder: "/srv", Variables: map[string]string{}}
			for _, variable := range setting.Variables { // as the scan does: its own only
				start.Variables[variable] = test.variables[variable]
			}
			if strings.HasPrefix(setting.Name, "providers.") || setting.Name == serviceconf.TraefikConfigOption { // Traefik's
				got = append(got, setting.Value(start))
			}
		}
		if strings.Join(got, "|") != test.want {
			t.Errorf("%s %v: got %q, want %q", test.line, test.variables, got, test.want)
		}
	}
	for name, want := range map[string]bool{"traefik": true, "nginx": false, "traefik-helper": false} {
		for _, setting := range (Collector{}).StartSettings() {
			if others := strings.Contains(setting.Name, " "); !others && setting.UsedBy(processreport.Program{Name: name}) != want {
				t.Errorf("%s is asked of %s: %v", setting.Name, name, !want)
			}
		}
	}
}

// startedReport is the report after Traefik has been found running, on the
// machine or in containers.
func startedReport(started subject.StartedPrograms) *hostreport.Report {
	report := &hostreport.Report{}
	started.System = "linux"
	Collector{}.MarkStarted(report, started)
	return report
}

// listed gives the settings of a report as "name value where".
func listed(report *hostreport.Report) []string {
	got := []string{}
	for _, s := range report.ServiceSettings {
		got = append(got, s.Name+" "+s.Value+" "+servicesettings.Where(s))
	}
	return got
}

// traefikRun is a running Traefik with these settings from its command line.
func traefikRun(settings map[string]string) processreport.Process {
	return processreport.Process{Program: "/usr/local/bin/traefik", Settings: settings}
}

const weakTraefik = "tls:\n  options:\n    default:\n      maxVersion: VersionTLS12\n"

// The machine's own Traefik.
func TestTraefikStarted(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	write(t, folder, "a.yml", weakTraefik)
	file := filepath.Join(folder, "a.yml")
	report := startedReport(subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{
		traefikRun(map[string]string{serviceconf.TraefikFolderOption: folder}),
		traefikRun(map[string]string{serviceconf.TraefikFileOption: file}), // the same file again
		traefikRun(map[string]string{serviceconf.TraefikFileOption: "a.yml"}),
		traefikRun(nil),
	}}})
	if got, want := listed(report), []string{"maxVersion VersionTLS12 " + file + " line 4"}; !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if len(servicesettings.Restrictions(report)) != 1 {
		t.Error("the setting is not held against the machine")
	}
	if got := startedReport(subject.StartedPrograms{}); len(got.ServiceSettings) != 0 {
		t.Errorf("no programs could be listed: %q", listed(got))
	}
}

// In a container the files are the container's own, and the same file in two
// containers is two settings.
func TestTraefikInContainers(t *testing.T) {
	t.Parallel()
	container := func(name string, process processreport.Process, files map[string]string) subject.StartedContainer {
		root := t.TempDir()
		for file, text := range files {
			write(t, root, file, text)
		}
		return subject.StartedContainer{Name: name, Root: root, Result: processreport.Result{Processes: []processreport.Process{process}}}
	}
	named := traefikRun(map[string]string{serviceconf.TraefikFolderOption: "/config", serviceconf.TraefikFileOption: "/other.yml"})
	report := startedReport(subject.StartedPrograms{Containers: []subject.StartedContainer{
		container("one", named, map[string]string{"/config/tls.yml": weakTraefik, "/other.yml": weakTraefik}),
		container("two", named, map[string]string{"/config/tls.yml": weakTraefik}),
		container("own file", named, map[string]string{"/config/tls.yml": weakTraefik, "/etc/traefik/traefik.yml": weakTraefik}),
		container("not Traefik", processreport.Process{Program: "/bin/sh"}, map[string]string{"/etc/traefik/traefik.yml": weakTraefik}),
	}})
	want := []string{
		"maxVersion VersionTLS12 /config/tls.yml line 4 in one",
		"maxVersion VersionTLS12 /config/tls.yml line 4 in two",
		"maxVersion VersionTLS12 /etc/traefik/traefik.yml line 4 in own file",
	}
	if got := listed(report); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// The file --configFile names is used alone, unless it is not there.
func TestTraefikConfigFile(t *testing.T) {
	t.Parallel()
	const (
		names = "entryPoints:\n  w:\n    address: 127.0.0.1:443\nproviders:\n  file:\n    filename: /named.yml\n"
		usual = "/etc/traefik/traefik.yml"
	)
	weakest := strings.Replace(weakTraefik, "12", "11", 1)
	for name, test := range map[string]struct {
		file  string
		files map[string]string
		want  []string
	}{
		"used":            {"/srv/t.yml", map[string]string{"/srv/t.yml": names, "/named.yml": weakTraefik}, []string{"/named.yml line 4 local"}},
		"alone":           {"/srv/t.yml", map[string]string{"/srv/t.yml": names, "/named.yml": weakTraefik, usual: weakest, "/d/a.yml": weakest}, []string{"/named.yml line 4 local"}},
		"nothing in it":   {"/srv/t.yml", map[string]string{"/srv/t.yml": "api: {}\n", usual: weakest, "/d/a.yml": weakest}, []string{}},
		"missing":         {"/srv/t.yml", map[string]string{"/d/a.yml": weakTraefik}, []string{"/d/a.yml line 4"}},
		"missing, usual":  {"/srv/t.yml", map[string]string{usual: weakTraefik, "/d/a.yml": weakest}, []string{usual + " line 4"}},
		"not a full name": {"t.yml", map[string]string{"/d/a.yml": weakest}, []string{}},
	} {
		root := t.TempDir()
		for file, text := range test.files {
			write(t, root, file, text)
		}
		report := startedReport(subject.StartedPrograms{Containers: []subject.StartedContainer{{Root: root, Result: processreport.Result{
			Processes: []processreport.Process{traefikRun(map[string]string{serviceconf.TraefikConfigOption: test.file, serviceconf.TraefikFolderOption: "/d"})}}}}})
		got := []string{}
		for _, s := range report.ServiceSettings {
			where := servicesettings.Where(s)
			if s.LocalOnly {
				where += " local"
			}
			got = append(got, where)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

// Services in containers: those that run, with the container's own files, and judged
// apart from the machine's and other containers'.
func TestServicesInContainers(t *testing.T) {
	t.Parallel()
	const (
		curve = "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519;\n}\n"
		httpd = "Listen 443\nInclude conf/extra/tls.conf\n"
	)
	container := func(name string, programs []string, files map[string]string) subject.StartedContainer {
		root := t.TempDir()
		for file, text := range files {
			write(t, root, file, text)
		}
		processes := []processreport.Process{}
		for _, program := range programs {
			processes = append(processes, processreport.Process{Program: program})
		}
		return subject.StartedContainer{Name: name, Root: root, Result: processreport.Result{Processes: processes}}
	}
	nginxFiles := map[string]string{"/usr/sbin/nginx": "", "/etc/nginx/nginx.conf": curve}
	report := startedReport(subject.StartedPrograms{Containers: []subject.StartedContainer{
		container("web", []string{"/bin/sh", "/usr/sbin/nginx", "/usr/sbin/nginx"}, nginxFiles),
		container("web2", []string{"/usr/sbin/nginx"}, nginxFiles),
		container("not running", []string{"/bin/sh"}, nginxFiles),
		container("httpd", []string{"/usr/local/apache2/bin/httpd"}, map[string]string{"/usr/local/apache2/bin/httpd": "",
			"/usr/local/apache2/conf/httpd.conf": httpd, "/usr/local/apache2/conf/extra/tls.conf": "SSLProtocol TLSv1.2\n"}),
		container("haproxy", []string{"/usr/local/sbin/haproxy"}, map[string]string{"/usr/local/sbin/haproxy": "",
			"/usr/local/etc/haproxy/haproxy.cfg": "frontend f\n  bind :443 ssl crt /c.pem curves X25519\n"}),
		container("pg17", []string{"/usr/local/bin/postgres"}, map[string]string{"/usr/local/bin/postgres": "",
			"/var/lib/postgresql/data/PG_VERSION": "17\n", "/var/lib/postgresql/data/postgresql.conf": "listen_addresses = '*'\nssl = on\n"}),
		container("pg19", []string{"/usr/local/bin/postgres"}, map[string]string{"/usr/local/bin/postgres": "",
			"/var/lib/postgresql/19/docker/PG_VERSION": "19\n", "/var/lib/postgresql/19/docker/postgresql.conf": "listen_addresses = '*'\nssl = on\n"}),
	}})
	want := []string{
		"ssl_ecdh_curve X25519 /etc/nginx/nginx.conf line 3 in web",
		"ssl_ecdh_curve X25519 /etc/nginx/nginx.conf line 3 in web2",
		"sslprotocol TLSv1.2 /usr/local/apache2/conf/extra/tls.conf line 1 in httpd",
		"bind curves X25519 /usr/local/etc/haproxy/haproxy.cfg line 2 in haproxy",
		"ssl_ecdh_curve prime256v1 /var/lib/postgresql/data/postgresql.conf in pg17",
		"ssl_groups X25519:prime256v1 /var/lib/postgresql/19/docker/postgresql.conf in pg19",
	}
	if got := listed(report); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := len(servicesettings.Restrictions(report)); got != len(want) {
		t.Errorf("%d of the %d are held against the machine", got, len(want))
	}
}

// named is a running program that was told of these files when it was started.
func named(program, option string, files ...string) processreport.Process {
	text, _ := json.Marshal(files)
	return processreport.Process{Program: program, Settings: map[string]string{option: string(text)}}
}

// The machine's own services, with their files anywhere. The program need not be in a
// usual place either.
func TestNamedFiles(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	put := func(name, text string) string {
		write(t, folder, name, text)
		return folder + "/" + name
	}
	tls12 := put("h.cfg", "global\n  ssl-default-bind-options ssl-max-ver TLSv1.2\n")
	binds := put("d/20.cfg", "frontend f\n  bind :8443 ssl crt /c.pem\n")
	local := put("local.cfg", "frontend f\n  bind 127.0.0.1:8444 ssl crt /c.pem\n")
	own := put("own.cfg", "frontend f\n  bind :8445 ssl crt /c.pem ssl-max-ver TLSv1.3\n")
	report := startedReport(subject.StartedPrograms{Result: &processreport.Result{Processes: []processreport.Process{
		// Neither HAProxy file says anything alone. The second copy never uses the default.
		named("/opt/haproxy", "haproxy -f", tls12, own),
		named("/opt/haproxy", "haproxy -f", tls12, folder+"/d"),
		named("/opt/haproxy", "haproxy -f", tls12, local),
		named("/opt/haproxy", "haproxy -f", binds, tls12, "/not/there"),
		named("/opt/nginx", "nginx -c", put("n.conf", "http { server { listen 443 ssl; ssl_ecdh_curve X25519; } }")),
		named("/opt/redis-server", "redis-server FILE", put("r.conf", "tls-port 6379\ntls-protocols TLSv1.2\n")),
		named("/opt/valkey-server", "valkey-server FILE", put("v.conf", "tls-port 6379\ntls-protocols TLSv1.2\n")),
		named("/opt/caddy", "caddy --config", put("site", "https://a.example {\n  tls {\n    curves x25519\n  }\n}\n")),
		named("/opt/caddy", "caddy --config", put("caddy.json", caddyAsJSON)),
		named("/opt/envoy", "envoy -c", put("e.yaml", weakEnvoy)),
		named("/opt/httpd", "httpd -f", put("a.conf", "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol TLSv1.2\n</VirtualHost>\n")),
		named("/opt/stunnel", "stunnel FILE", put("s.conf", "[x]\naccept = 444\nconnect = 80\ncert = /c.pem\ncurves = X25519\n")),
		named("/opt/mosquitto", "mosquitto -c", put("m.conf", "listener 8883\ncertfile /c.pem\n")), // for its certificates only
	}}})
	want := []string{
		"ssl_ecdh_curve X25519 " + folder + "/n.conf line 1",
		"sslprotocol TLSv1.2 " + folder + "/a.conf line 3",
		"ssl-max-ver TLSv1.2 " + tls12 + " line 2",
		"bind ssl-max-ver TLSv1.3 " + own + " line 2",
		"curves X25519 " + folder + "/s.conf line 5",
		"tls-protocols TLSv1.2 " + folder + "/r.conf line 2",
		"tls-protocols TLSv1.2 " + folder + "/v.conf line 2",
		"curves x25519 " + folder + "/site line 3",
		"srv0.tls_connection_policies[a.example].curves x25519 " + folder + "/caddy.json line 3",
		"ecdh_curves X25519 " + folder + "/e.yaml line 7",
	}
	got := []string{}
	for _, line := range listed(report) {
		if strings.Contains(line, folder) {
			got = append(got, line)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for _, s := range report.ServiceSettings {
		if s.File == tls12 && (s.Unused != "" || s.LocalOnly || !slices.Equal(s.Ports, []int{8443, 8444})) {
			t.Errorf("HAProxy's default is used on 8443 and 8444, by two copies: %+v", s)
		}
	}
}

const caddyAsJSON = `{"apps": {"http": {"servers": {"srv0": {
  "listen": [":443"],
  "tls_connection_policies": [{"match": {"sni": ["a.example"]}, "curves": ["x25519"]}]
}}}}}
`

const weakEnvoy = `static_resources:
  listeners:
  - filter_chains:
    - transport_socket:
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context: { tls_params: { ecdh_curves: [X25519] } }
`

// What the service was told to read takes the place of the same setting from the usual
// places, where one file of several was read alone.
func TestNamedFilesWinOverUsual(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	write(t, folder, "h.cfg", "defaults\n  ssl-default-bind-curves X25519\nfrontend f\n  bind :1 ssl crt /c.pem\n")
	write(t, folder, "z.cfg", "global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n")
	main := folder + "/h.cfg"
	report := &hostreport.Report{ServiceSettings: readHAProxy("/", serviceconf.Named{"HAProxy": {{Program: "/opt/haproxy", Files: []string{main}}}}.Layouts("/", serviceconf.HAProxy)[0])}
	if len(report.ServiceSettings) != 1 || report.ServiceSettings[0].Unused != "" {
		t.Fatalf("alone, the setting is used: %+v", report.ServiceSettings)
	}
	Collector{}.MarkStarted(report, subject.StartedPrograms{System: "linux", Result: &processreport.Result{Processes: []processreport.Process{
		named("/opt/haproxy", "haproxy -f", main, folder+"/z.cfg")}}})
	if got := report.ServiceSettings; len(got) != 2 || got[0].File != main || got[0].Unused == "" || got[1].Unused != "" {
		t.Errorf("the second file's setting comes later and wins: %+v", got)
	}
}

// In a container the usual file is not read if the service was told of another.
func TestNamedFilesInContainers(t *testing.T) {
	t.Parallel()
	container := func(name string, process processreport.Process) subject.StartedContainer {
		root := t.TempDir()
		write(t, root, "/usr/sbin/nginx", "")
		for _, file := range []string{"/etc/nginx/nginx.conf", "/s/n.conf"} {
			write(t, root, file, "http { server { listen 443 ssl; ssl_ecdh_curve X25519; } }")
		}
		return subject.StartedContainer{Name: name, Root: root, Result: processreport.Result{Processes: []processreport.Process{process, {Program: "/usr/sbin/nginx"}}}}
	}
	report := startedReport(subject.StartedPrograms{Containers: []subject.StartedContainer{
		container("told", named("/usr/sbin/nginx", "nginx -c", "/s/n.conf")),
		container("gone", named("/usr/sbin/nginx", "nginx -c", "/s/gone.conf")),
	}})
	want := []string{"ssl_ecdh_curve X25519 /s/n.conf line 1 in told", "ssl_ecdh_curve X25519 /etc/nginx/nginx.conf line 1 in gone"}
	if got := listed(report); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// given is a process with settings from its command line.
func given(program, option string, settings ...serviceconf.Given) processreport.Process {
	text, _ := json.Marshal(settings)
	return processreport.Process{Program: program, Settings: map[string]string{option: string(text)}}
}

// What a service was given on its command line wins over its files, of which nothing that is
// overridden is left.
func TestGivenSettings(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	write(t, folder, "postgresql.conf", "ssl = on\nssl_groups = 'X25519MLKEM768'\nssl_ciphers = 'HIGH'\n")
	write(t, folder, "postgresql.auto.conf", "ssl_max_protocol_version = 'TLSv1.3'\n")
	write(t, folder, "PG_VERSION", "18\n")
	main := folder + "/postgresql.conf"
	postgres := given("/opt/postgres", "postgres -c", serviceconf.Given{Name: "ssl_ecdh_curve", Value: "X25519"}, serviceconf.Given{Name: "ssl_max_protocol_version", Value: "TLSv1.2"})
	postgres.Settings["postgres -D"] = `["` + main + `"]`
	report := &hostreport.Report{ServiceSettings: []servicereport.Setting{
		{Service: "PostgreSQL", File: main, Line: 2, Name: "ssl_groups", Value: "X25519MLKEM768"},
		{Service: "PostgreSQL", File: folder + "/postgresql.auto.conf", Line: 1, Name: "ssl_max_protocol_version", Value: "TLSv1.3"},
		{Service: "PostgreSQL", File: "/another/postgresql.conf", Line: 2, Name: "ssl_groups", Value: "X25519"},
	}}
	redis := func(value string) processreport.Process {
		return given("/opt/redis-server", "redis-server --tls", serviceconf.Given{Name: "tls-port", Value: "6379"}, serviceconf.Given{Name: "tls-protocols", Value: value})
	}
	Collector{}.MarkStarted(report, subject.StartedPrograms{System: "linux", Result: &processreport.Result{Processes: []processreport.Process{
		postgres, redis("TLSv1.2"), redis("TLSv1.3"), redis("TLSv1.2"),
		given("/opt/mysqld", "mysqld --tls", serviceconf.Given{Name: "tls_version", Value: "TLSv1.2"}), // its files are not known
		given("/opt/traefik", serviceconf.TraefikTransport, serviceconf.Given{Name: "tcpServersTransport.tls.curvePreferences", Value: "X25519,CurveP256"}),
	}}})
	want := []string{
		"ssl_groups X25519 /another/postgresql.conf line 2",
		"ssl_ecdh_curve X25519 the command line",
		"ssl_max_protocol_version TLSv1.2 the command line",
		"ssl_ciphers HIGH " + main + " line 3",
		"tls-protocols TLSv1.2 the command line",
		"tls-protocols TLSv1.3 the command line of another copy",
	}
	got := listed(report)
	transport := "tcpServersTransport.curvePreferences X25519 CurveP256 the command line"
	if !slices.Contains(got, transport) {
		t.Errorf("no %q", transport)
	}
	got = slices.DeleteFunc(got, func(line string) bool { return line == transport })
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// In a container, a MySQL that was given settings is not listed a second time from its files.
func TestGivenInContainer(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, "/usr/sbin/mysqld", "")
	write(t, root, "/etc/my.cnf", "[mysqld]\ntls_version=TLSv1.3\ntls_ciphersuites=A\n")
	report := startedReport(subject.StartedPrograms{Containers: []subject.StartedContainer{{Name: "web", Root: root,
		Result: processreport.Result{Processes: []processreport.Process{given("/usr/sbin/mysqld", "mysqld --tls", serviceconf.Given{Name: "tls_version", Value: "TLSv1.2"})}}}}})
	if got, want := listed(report), []string{"tls_version TLSv1.2 the command line in web", "tls_ciphersuites A /etc/my.cnf line 3 in web"}; !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// A settings file in a folder where Traefik looks, which was tried with 3.8.3. The first that
// is there is used alone, and names in it start from the folder Traefik was started in.
func TestTraefikLooksForItsFile(t *testing.T) {
	t.Parallel()
	const (
		looks = `{"look":["/","/root/.config","/srv"],"started":"/srv"}`
		usual = "/etc/traefik/traefik.yml"
	)
	names := func(name string) string { return "providers:\n  file:\n    " + name + "\n" }
	for name, test := range map[string]struct {
		looks string
		files map[string]string
		want  []string
	}{
		"at the top":             {looks, map[string]string{"/traefik.yml": weakTraefik, "/root/.config/traefik.yml": weakTraefik, "/srv/traefik.yml": weakTraefik, "/d/a.yml": weakTraefik}, []string{"/traefik.yml line 4"}},
		"in the home folder":     {looks, map[string]string{"/root/.config/traefik.yml": weakTraefik, "/srv/traefik.toml": ""}, []string{"/root/.config/traefik.yml line 4"}},
		"where it was started":   {looks, map[string]string{"/srv/traefik.yaml": weakTraefik, "/srv/traefik.yml": weakTraefik}, []string{"/srv/traefik.yaml line 4"}},
		"the usual one first":    {looks, map[string]string{usual: weakTraefik, "/traefik.yml": weakTraefik}, []string{usual + " line 4"}},
		"nothing in it":          {looks, map[string]string{"/traefik.yml": "api: {}\n", "/d/a.yml": weakTraefik}, []string{}},
		"the option's, if none":  {looks, map[string]string{"/traefik.json": weakTraefik, "/d/a.yml": weakTraefik}, []string{"/d/a.yml line 4"}},
		"a file it names":        {looks, map[string]string{"/traefik.yml": names("filename: ./tls.yml"), "/srv/tls.yml": weakTraefik, "/tls.yml": weakTraefik}, []string{"/srv/tls.yml line 4"}},
		"a folder it names":      {looks, map[string]string{"/srv/traefik.yml": names("directory: conf"), "/srv/conf/tls.yml": weakTraefik}, []string{"/srv/conf/tls.yml line 4"}},
		"named in the usual one": {looks, map[string]string{usual: names("directory: conf"), "/srv/conf/tls.yml": weakTraefik}, []string{"/srv/conf/tls.yml line 4"}},
		"folder not known":       {`{"look":["/"],"started":""}`, map[string]string{"/traefik.yml": names("filename: tls.yml"), "/tls.yml": weakTraefik}, []string{}},
		"every file there is":    {`{"look":["/"],"started":"/"}`, map[string]string{"/traefik.yml": names("directory: ./"), "/home/a.yml": weakTraefik}, []string{}},
		"not known where":        {"", map[string]string{"/traefik.yml": weakTraefik, "/d/a.yml": weakTraefik}, []string{"/d/a.yml line 4"}},
	} {
		root := t.TempDir()
		for file, text := range test.files {
			write(t, root, file, text)
		}
		report := startedReport(subject.StartedPrograms{Containers: []subject.StartedContainer{{Root: root, Result: processreport.Result{
			Processes: []processreport.Process{traefikRun(map[string]string{serviceconf.TraefikFolders: test.looks, serviceconf.TraefikFolderOption: "/d"})}}}}})
		got := []string{}
		for _, s := range report.ServiceSettings {
			got = append(got, servicesettings.Where(s))
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

// The folders, from the two variables and the one it was started in.
func TestTraefikFolders(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		folder    string
		variables map[string]string
		want      string
	}{
		{"/srv", nil, `{"look":["/","/.config","/srv"],"started":"/srv"}`},
		{"/", map[string]string{"HOME": "/root"}, `{"look":["/","/root/.config","/"],"started":"/"}`},
		{"/srv", map[string]string{"HOME": "h", "XDG_CONFIG_HOME": "/x/"}, `{"look":["/x","/srv/h/.config","/srv"],"started":"/srv"}`},
		{"", map[string]string{"HOME": "h", "XDG_CONFIG_HOME": ""}, `{"look":["/"],"started":""}`},
	} {
		for _, setting := range (Collector{}).StartSettings() {
			if setting.Name != serviceconf.TraefikFolders {
				continue
			}
			if got := setting.Value(processreport.Start{Folder: test.folder, Variables: test.variables}); got != test.want {
				t.Errorf("%q %v: got %s, want %s", test.folder, test.variables, got, test.want)
			}
		}
	}
}
