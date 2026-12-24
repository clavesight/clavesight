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
)

// What each command line was seen to do is in started.go.
func TestTraefikCommandLine(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]string{
		"traefik --providers.file.directory=/d":                                            "/d|",
		"traefik --providers.file.directory /d":                                            "/d|",
		"traefik -providers.file.directory=/d":                                             "/d|",
		"traefik traefik --Providers.File.Directory=/d --api":                              "/d|",
		"traefik --providers.file.filename=a/b.yml":                                        "|/srv/a/b.yml",
		"traefik --providers.file.filename=/a.yml --providers.file.filename=/b.yml":        "|/b.yml",
		"traefik --providers.file.filename=/a.yml --providers.file.directory=/d":           "/d|/a.yml",
		"traefik --configFile=/t.yml --providers.file.directory=/d":                        "|",
		"traefik --configfile /t.yml --providers.file.directory=/d":                        "|",
		"traefik --providers.file.directory":                                               "|",
		"traefik --providers.file.directory=":                                              "|",
		"traefik providers.file.directory=/d":                                              "|",
		"traefik --providers.file.directoryx=/d --providers.docker --acme.password=secret": "|",
		"": "|",
	} {
		got := []string{}
		for _, setting := range (Subject{}).StartSettings() {
			got = append(got, setting.Value(processreport.Start{Arguments: strings.Fields(line), Folder: "/srv"}))
		}
		if strings.Join(got, "|") != want {
			t.Errorf("%s: got %q, want %q", line, got, want)
		}
	}
	for name, want := range map[string]bool{"traefik": true, "nginx": false, "traefik-helper": false} {
		for _, setting := range (Subject{}).StartSettings() {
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
	Subject{}.MarkStarted(report, started)
	return report
}

// listed gives the settings of a report as "name value where".
func listed(report *hostreport.Report) []string {
	got := []string{}
	for _, s := range report.ServiceSettings {
		got = append(got, s.Name+" "+s.Value+" "+Where(s))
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
	if len(Restrictions(report)) != 1 {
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
	if got := rowName(report.ServiceSettings[0]); got != "Traefik setting `maxVersion` in one" {
		t.Errorf("the row is called %q", got)
	}
}
