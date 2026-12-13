//go:build !windows

package hostscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/host/running"
)

func TestMarkUse(t *testing.T) {
	parts := []PQPart{
		{Protocol: "TLS", PostQuantum: ReadyYes, usedFile: "/lib/new.so"},
		{Protocol: "TLS", PostQuantum: ReadyNo, usedFile: "/opt/old/libcrypto.so.1.1"},
		{Protocol: "TLS", PostQuantum: ReadyNo, usedFile: "/var/lib/docker/overlay2/x/libssl.so"},
		{Protocol: "TLS", PostQuantum: ReadyYes, usedFile: "/opt/java", usedFolder: true},
		{Protocol: "SSH", PostQuantum: ReadyNo, usedFile: "/lib/libssh.so.4"},
	}
	report := &Report{Machine: Machine{Administrator: "yes"}}
	all := markUse(report, parts, running.Result{Processes: []running.Process{
		{Program: "/usr/sbin/web", Files: []string{"/lib/new.so"}, Ports: []int{443}},
		{Program: "/opt/java/bin/java", Replaced: []string{"/usr/lib/libcrypto.so.3"}},
	}})

	for i, want := range []string{UseListening, UseNotSeen, "", UseRunning, UseNotSeen} {
		if parts[i].Use != want {
			t.Errorf("part %d: %q, want %q", i, parts[i].Use, want)
		}
	}
	if !report.Running.Complete || len(report.Running.Replaced) != 1 {
		t.Errorf("running: %+v", report.Running)
	}
	if len(all) != 6 || all[5].PostQuantum != ReadyUnknown || all[5].Use != UseRunning {
		t.Errorf("old copy: %+v", all)
	}
	// The container's copy still counts; the unused old one does not.
	if got := overall(parts, "TLS", true); got != ReadyPartly {
		t.Errorf("TLS: %s", got)
	}
	if got := overall(append(parts[:2:2], parts[3]), "TLS", true); got != ReadyYes {
		t.Errorf("TLS without the container: %s", got)
	}
	// Not everything seen: every find counts.
	if got := overall(parts[:2], "TLS", false); got != ReadyPartly {
		t.Errorf("incomplete: %s", got)
	}
	// Nothing of this protocol in use: every find counts.
	if got := overall(parts, "SSH", true); got != ReadyNo {
		t.Errorf("SSH: %s", got)
	}
}

// A library nothing runs but a program on the disk needs is "linked", and
// still counts; one nothing needs does not.
func TestLinkedCounts(t *testing.T) {
	parts := []PQPart{
		{Protocol: "TLS", PostQuantum: ReadyYes, usedFile: "/lib/libcrypto.so.3"},
		{Protocol: "TLS", PostQuantum: ReadyNo, usedFile: "/lib/libcrypto.so.1.1"},
		{Protocol: "TLS", PostQuantum: ReadyNo, usedFile: "/lib/libcrypto.so.1.0.2"},
	}
	report := &Report{Machine: Machine{Administrator: "yes"}, Libraries: []Library{
		{Path: "/lib/libcrypto.so.3"},
		{Path: "/lib/libcrypto.so.1.1", LinkedBy: []string{"/usr/bin/backup", "/usr/lib/python2.7/_ssl.so"}},
		{Path: "/lib/libcrypto.so.1.0.2"},
	}}
	markUse(report, parts, running.Result{Processes: []running.Process{
		{Program: "/usr/sbin/web", Files: []string{"/lib/libcrypto.so.3"}},
	}})
	for i, want := range []string{UseRunning, UseLinked, UseNotSeen} {
		if parts[i].Use != want {
			t.Errorf("part %d: %q, want %q", i, parts[i].Use, want)
		}
	}
	if parts[1].UsedBy != "_ssl.so, backup" {
		t.Errorf("linked by: %q", parts[1].UsedBy)
	}
	// 1.1 is needed, so it counts; 1.0.2 is not.
	if got := overall(parts, "TLS", true); got != ReadyPartly {
		t.Errorf("TLS: %s", got)
	}
	if got := overall([]PQPart{parts[0], parts[2]}, "TLS", true); got != ReadyYes {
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
	report := &Report{Machine: Machine{Administrator: "yes"}}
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
	if all[0].PostQuantum != ReadyNo || !strings.Contains(all[0].What, "OpenSSL 3.2.2") {
		t.Errorf("readable copy: %+v", all[0])
	}
	if all[1].PostQuantum != ReadyUnknown || !strings.Contains(all[1].Why, "could not be read") {
		t.Errorf("unreadable copy: %+v", all[1])
	}
}
