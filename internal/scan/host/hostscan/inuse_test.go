//go:build !windows

package hostscan

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
)

func TestMarkUse(t *testing.T) {
	parts := []subject.StackPart{
		{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyYes}, File: "/lib/new.so"},
		{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyNo}, File: "/opt/old/libcrypto.so.1.1"},
		{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyNo}, File: "/var/lib/docker/overlay2/x/libssl.so"},
		{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyYes}, File: "/opt/java", Folder: true},
		{PQPart: hostreport.PQPart{Protocol: "SSH", PostQuantum: hostreport.ReadyNo}, File: "/lib/libssh.so.4"},
	}
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}}
	all := markUse(report, parts, running.Result{Processes: []running.Process{
		{Program: "/usr/sbin/web", Files: []string{"/lib/new.so"}, Ports: []int{443}},
		{Program: "/opt/java/bin/java", Replaced: []string{"/usr/lib/libcrypto.so.3"}},
	}})

	for i, want := range []string{hostreport.UseListening, hostreport.UseNotSeen, "", hostreport.UseRunning, hostreport.UseNotSeen} {
		if parts[i].Use != want {
			t.Errorf("part %d: %q, want %q", i, parts[i].Use, want)
		}
	}
	if !report.Running.Complete || len(report.Running.Replaced) != 1 {
		t.Errorf("running: %+v", report.Running)
	}
	if len(all) != 6 || all[5].PostQuantum != hostreport.ReadyUnknown || all[5].Use != hostreport.UseRunning {
		t.Errorf("old copy: %+v", all)
	}
	// The container's copy still counts; the unused old one does not.
	if got := readiness.Overall(plain(parts), "TLS", true); got != hostreport.ReadyPartly {
		t.Errorf("TLS: %s", got)
	}
	if got := readiness.Overall(plain(append(parts[:2:2], parts[3])), "TLS", true); got != hostreport.ReadyYes {
		t.Errorf("TLS without the container: %s", got)
	}
	// Not everything seen: every find counts.
	if got := readiness.Overall(plain(parts[:2]), "TLS", false); got != hostreport.ReadyPartly {
		t.Errorf("incomplete: %s", got)
	}
	// Nothing of this protocol in use: every find counts.
	if got := readiness.Overall(plain(parts), "SSH", true); got != hostreport.ReadyNo {
		t.Errorf("SSH: %s", got)
	}
}

// A library nothing runs but a program on the disk needs is "linked", and
// still counts; one nothing needs does not.
func TestLinkedCounts(t *testing.T) {
	parts := []subject.StackPart{
		{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyYes}, File: "/lib/libcrypto.so.3"},
		{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyNo}, File: "/lib/libcrypto.so.1.1"},
		{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyNo}, File: "/lib/libcrypto.so.1.0.2"},
	}
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}, Libraries: []hostreport.Library{
		{Path: "/lib/libcrypto.so.3"},
		{Path: "/lib/libcrypto.so.1.1", LinkedBy: []string{"/usr/bin/backup", "/usr/lib/python2.7/_ssl.so"}},
		{Path: "/lib/libcrypto.so.1.0.2"},
	}}
	markUse(report, parts, running.Result{Processes: []running.Process{
		{Program: "/usr/sbin/web", Files: []string{"/lib/libcrypto.so.3"}},
	}})
	for i, want := range []string{hostreport.UseRunning, hostreport.UseLinked, hostreport.UseNotSeen} {
		if parts[i].Use != want {
			t.Errorf("part %d: %q, want %q", i, parts[i].Use, want)
		}
	}
	if parts[1].UsedBy() != "_ssl.so, backup" {
		t.Errorf("linked by: %q", parts[1].UsedBy())
	}
	// 1.1 is needed, so it counts; 1.0.2 is not.
	if got := readiness.Overall(plain(parts), "TLS", true); got != hostreport.ReadyPartly {
		t.Errorf("TLS: %s", got)
	}
	if got := readiness.Overall([]hostreport.PQPart{parts[0].PQPart, parts[2].PQPart}, "TLS", true); got != hostreport.ReadyYes {
		t.Errorf("TLS without the linked one: %s", got)
	}
}

// An old copy that can be read is judged by what it can do; one that cannot
// stays unknown.
func TestReplacedCopyIsRead(t *testing.T) {
	dir := t.TempDir()
	readable := filepath.Join(dir, "old-copy")
	contents := "\x7fELF\x02\x01\x01\x00 OpenSSL 3.2.2 4 Jun 2026 "
	if err := os.WriteFile(readable, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}}
	all := markUse(report, nil, running.Result{Processes: []running.Process{
		{Program: "/usr/sbin/web", Replaced: []string{"/usr/lib/libcrypto.so.3"},
			ReplacedCopies: map[string]string{"/usr/lib/libcrypto.so.3": readable}},
		{Program: "/usr/sbin/other", Replaced: []string{"/usr/lib/libgnutls.so.30"},
			ReplacedCopies: map[string]string{"/usr/lib/libgnutls.so.30": filepath.Join(dir, "missing")}},
	}})
	if len(all) != 2 {
		t.Fatalf("parts: %+v", all)
	}
	// Sorted by path: libcrypto first.
	if all[0].PostQuantum != hostreport.ReadyNo || !strings.Contains(all[0].What, "OpenSSL 3.2.2") {
		t.Errorf("readable copy: %+v", all[0])
	}
	if all[1].PostQuantum != hostreport.ReadyUnknown || !strings.Contains(all[1].Why, "could not be read") {
		t.Errorf("unreadable copy: %+v", all[1])
	}
}

// A program that receives on a UDP port (an IPsec daemon) accepts packets
// from other machines, so what it uses is "listening", as for TCP; and the
// report keeps the UDP ports apart from the TCP ones.
func TestUDPListeningCounts(t *testing.T) {
	parts := []subject.StackPart{
		{PQPart: hostreport.PQPart{Protocol: "VPN", PostQuantum: hostreport.ReadyYes}, File: "/usr/lib/ipsec/charon"},
		{PQPart: hostreport.PQPart{Protocol: "VPN", PostQuantum: hostreport.ReadyNo}, File: "/usr/lib/ipsec/pluto"},
	}
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}}
	markUse(report, parts, running.Result{Processes: []running.Process{
		{Program: "/usr/lib/ipsec/charon", UDPPorts: []int{500, 4500}},
		{Program: "/usr/lib/ipsec/pluto"}, // running, but nothing received on
	}})
	if parts[0].Use != hostreport.UseListening || parts[0].UsedBy() != "charon; listening on UDP 500, 4500" {
		t.Errorf("charon: %q, %q", parts[0].Use, parts[0].UsedBy())
	}
	if parts[1].Use != hostreport.UseRunning {
		t.Errorf("pluto: %q", parts[1].Use)
	}
	for _, file := range report.ReadinessFacts.Files {
		if file.Path == "/usr/lib/ipsec/charon" && (len(file.Ports) != 0 || len(file.UDPPorts) != 2) {
			t.Errorf("recorded %+v", file)
		}
	}
}

// plain gives the report's parts of stack parts.
func plain(parts []subject.StackPart) []hostreport.PQPart {
	result := []hostreport.PQPart{}
	for _, part := range parts {
		result = append(result, part.PQPart)
	}
	return result
}

// Each program's own ports are recorded, so a report can say which program
// listens on which port: two programs sharing a library, one on TCP and one
// on UDP, and a third that listens on nothing.
func TestPortsAreRecordedForEachProgram(t *testing.T) {
	parts := []subject.StackPart{{PQPart: hostreport.PQPart{Protocol: "TLS", PostQuantum: hostreport.ReadyYes}, File: "/lib/libssl.so"}}
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}}
	markUse(report, parts, running.Result{Processes: []running.Process{
		{Program: "/usr/sbin/nginx", Files: []string{"/lib/libssl.so"}, Ports: []int{443, 80}},
		{Program: "/usr/sbin/charon", Files: []string{"/lib/libssl.so"}, UDPPorts: []int{500}},
		{Program: "/usr/bin/curl", Files: []string{"/lib/libssl.so"}},
	}})
	want := []hostreport.ProgramPorts{{Program: "charon", Ports: []int{}, UDPPorts: []int{500}}, {Program: "nginx", Ports: []int{80, 443}, UDPPorts: []int{}}}
	for _, file := range report.ReadinessFacts.Files {
		if file.Path == "/lib/libssl.so" {
			if !reflect.DeepEqual(file.ProgramPorts, want) {
				t.Errorf("program ports %+v, want %+v", file.ProgramPorts, want)
			}
			if !reflect.DeepEqual(file.Ports, []int{80, 443}) || len(file.Programs) != 3 {
				t.Errorf("the totals changed: %+v", file)
			}
			return
		}
	}
	t.Error("no record for the library")
}

// TestRunningGODEBUG: a Go program is judged by the GODEBUG settings its
// running copies have, found by their program's path; a program that is not
// running, or that has no setting, is as its file says.
func TestRunningGODEBUG(t *testing.T) {
	built := func(path string) hostreport.GoProgram {
		return hostreport.GoProgram{Path: path, GoVersion: "go1.25.3", UsesTLS: true, DefaultGODEBUG: "tlsmlkem=0", Primitives: []string{"Go-TLS-no-post-quantum"}}
	}
	report := &hostreport.Report{GoPrograms: []hostreport.GoProgram{built("/usr/bin/on"), built("/usr/bin/plain"), built("/usr/bin/stopped")}}
	markGoSettings(report, []running.Process{
		{Program: "/usr/bin/on", GODEBUG: "tlsmlkem=1"},
		{Program: "/usr/bin/plain"},
		{Program: "/usr/bin/other", GODEBUG: "tlsmlkem=1"},
	}, func(path string) string { return path })
	if got := report.GoPrograms[0].Primitives; got[0] != "Go-TLS-ML-KEM" || report.GoPrograms[0].RunningGODEBUG[0] != "tlsmlkem=1" {
		t.Errorf("the program run with a setting: %v %v", got, report.GoPrograms[0].RunningGODEBUG)
	}
	for _, g := range report.GoPrograms[1:] {
		if g.Primitives[0] != "Go-TLS-no-post-quantum" || len(g.RunningGODEBUG) != 0 {
			t.Errorf("%s changed: %v %v", g.Path, g.Primitives, g.RunningGODEBUG)
		}
	}
}

// TestGoUnchecked: a Go program that uses TLS says why a running copy's
// GODEBUG may have been missed, and says nothing when every copy was seen.
func TestGoUnchecked(t *testing.T) {
	all := &running.Result{}
	unreadable := &running.Result{Processes: []running.Process{{Program: "/usr/bin/tool", EnvironmentUnread: true}}}
	cases := []struct {
		name   string
		result *running.Result
		goos   string
		root   scalar.Tri
		path   string
		want   string
	}{
		{"everything seen", all, "linux", scalar.Yes, "/usr/bin/tool", ""},
		{"not root", all, "linux", scalar.No, "/usr/bin/tool", "the scan was not run as root"},
		{"hidden processes", &running.Result{Hidden: 1}, "linux", scalar.Yes, "/usr/bin/tool", "some running programs could not be read"},
		{"refused by name", &running.Result{Protected: 1, Refused: []string{"Tool"}}, "windows", scalar.Yes, "/usr/bin/tool", "some running programs could not be read"},
		{"another program refused", &running.Result{Protected: 1, Refused: []string{"lsass.exe"}}, "windows", scalar.Yes, "/usr/bin/tool", ""},
		{"environment unread", unreadable, "linux", scalar.Yes, "/usr/bin/tool", "some running programs could not be read"},
		{"no process list", nil, "linux", scalar.Yes, "/usr/bin/tool", "running programs could not be listed"},
		{"not administrator", all, "windows", scalar.No, "/usr/bin/tool", "the scan was not run as administrator"},
		{"FreeBSD, everything seen", all, "freebsd", scalar.Yes, "/usr/bin/tool", ""},
		{"another system", all, "darwin", scalar.Yes, "/usr/bin/tool", "clavesight does not read it on this system"},
	}
	for _, c := range cases {
		report := &hostreport.Report{GoPrograms: []hostreport.GoProgram{
			{Path: c.path, UsesTLS: true}, {Path: "/usr/bin/no-tls"},
		}}
		report.Machine.Administrator = c.root
		markGoUnchecked(report, c.result, c.goos)
		if got := report.GoPrograms[0].RunningUnchecked; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if got := report.GoPrograms[1].RunningUnchecked; got != "" {
			t.Errorf("%s: a program without TLS: %q", c.name, got)
		}
	}
}
