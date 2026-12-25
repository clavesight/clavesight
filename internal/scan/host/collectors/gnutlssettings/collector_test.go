//go:build !windows

package gnutlssettings

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/gnutlssettings"
)

func write(t *testing.T, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsIn(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"":                {},
		"# SYSTEM = a\n[": {},
		"SYSTEM = NORMAL": {"@SYSTEM = NORMAL"},
		"[priorities]\r\nOwn=NORMAL:+GROUP-X25519-MLKEM768 # why\r\n":                         {"@Own = NORMAL:+GROUP-X25519-MLKEM768"},
		"[Global]\nOverride-Mode = allowlist\n[overrides]\nsecure-hash = a\n":                 {"override-mode = allowlist"},
		"[overrides]\ntls-disabled-group = b\ntls-disabled-group = c\n":                       {"tls-disabled-group = b", "tls-disabled-group = c"},
		"[overrides]\nTLS-disabled-KX = rsa\ninsecure-hash = sha1\ntls-disabled-mac = sha1\n": {"tls-disabled-kx = rsa", "tls-disabled-mac = sha1"},
		"[other]\ndisabled-version = TLS1.3\n":                                                {},
	} {
		if got := settingsIn(text); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}

func FuzzSettingsIn(f *testing.F) {
	f.Add("[overrides]\ndefault-priority-string = NORMAL\n")
	f.Fuzz(func(_ *testing.T, text string) { settingsIn(text) })
}

func TestCollect(t *testing.T) {
	t.Parallel()
	for _, file := range systemFiles {
		root := t.TempDir()
		report := &hostreport.Report{}
		Collector{}.Collect(report, root, nil)
		if report.GnuTLSConfig != nil {
			t.Errorf("no file: %+v", report.GnuTLSConfig)
		}
		write(t, root, file, "SYSTEM = NORMAL\n")
		Collector{}.Collect(report, root, nil)
		want := &gnutlsreport.Config{Path: file, Programs: []string{}, Read: true, Settings: []string{"@SYSTEM = NORMAL"}}
		if !reflect.DeepEqual(report.GnuTLSConfig, want) {
			t.Errorf("got %+v", report.GnuTLSConfig)
		}
	}
}

// Each file is read once, where the program that names it is.
func TestMarkStarted(t *testing.T) {
	t.Parallel()
	folder, container := t.TempDir(), t.TempDir()
	own := filepath.Join(folder, "own")
	write(t, folder, "own", "[overrides]\ndisabled-version = TLS1.3\n")
	write(t, container, "/srv/x", "SYSTEM = NORMAL\n")
	write(t, container, policyfiles.GnuTLSFile, "")
	process := func(program, file string) processreport.Process {
		return processreport.Process{Program: program, Settings: map[string]string{gnutlssettings.ConfigVariable: file}}
	}
	report := &hostreport.Report{}
	started := subject.StartedPrograms{
		Result: &processreport.Result{Processes: []processreport.Process{process("/usr/bin/b", own), process("/usr/bin/a", own), process("/usr/bin/a", own),
			process("/usr/bin/a", "relative"), process("/usr/bin/a", "")}},
		Containers: []subject.StartedContainer{{Name: "Docker container web", Root: container,
			Result: processreport.Result{Processes: []processreport.Process{process("/usr/bin/c", "/srv/x")}}}},
	}
	if missed := (Collector{}).MarkStarted(report, started); missed != nil {
		t.Errorf("without GnuTLS: %q", missed)
	}
	want := []struct {
		path, container string
		programs        int
		read, system    bool
	}{{own, "", 2, true, false}, {"relative", "", 1, false, false}, {"/srv/x", "Docker container web", 1, true, true}}
	if len(report.RunningGnuTLSConfigs) != len(want) {
		t.Fatalf("got %+v", report.RunningGnuTLSConfigs)
	}
	for i, w := range want {
		got := report.RunningGnuTLSConfigs[i]
		// This machine may have a crypto policy itself.
		if got.Path != w.path || got.Container != w.container || len(got.Programs) != w.programs || got.Read != w.read || w.container != "" && got.SystemDefault != w.system {
			t.Errorf("got %+v, want %+v", got, w)
		}
	}
	report.Libraries = []softwarereport.Library{{Name: "GnuTLS"}}
	if missed := (Collector{}).MarkStarted(report, subject.StartedPrograms{}); len(missed) != 1 {
		t.Errorf("with GnuTLS: %q", missed)
	}
}
