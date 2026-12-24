//go:build !windows

package servicesettings

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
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
			got = append(got, setting.Value(start))
		}
		if strings.Join(got, "|") != test.want {
			t.Errorf("%s %v: got %q, want %q", test.line, test.variables, got, test.want)
		}
	}
	for name, want := range map[string]bool{"traefik": true, "nginx": false, "traefik-helper": false} {
		for _, setting := range (Collector{}).StartSettings() {
			if setting.UsedBy(processreport.Program{Name: name}) != want {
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
		traefikRun(map[string]string{traefikFolderOption: folder}),
		traefikRun(map[string]string{traefikFileOption: file}), // the same file again
		traefikRun(map[string]string{traefikFileOption: "a.yml"}),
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
	named := traefikRun(map[string]string{traefikFolderOption: "/config", traefikFileOption: "/other.yml"})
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
			Processes: []processreport.Process{traefikRun(map[string]string{traefikConfigOption: test.file, traefikFolderOption: "/d"})}}}}})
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
