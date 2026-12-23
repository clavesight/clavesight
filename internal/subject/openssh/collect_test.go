package openssh

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// TestReadSSHClientConfig: only settings that apply to every connection
// are the machine's answer; those for particular hosts are kept apart; an
// Include inside "Match final all" (how RHEL brings in the crypto policy)
// counts as for every connection.
func TestReadSSHClientConfig(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "etc/ssh/ssh_config"),
		"Include /etc/ssh/ssh_config.d/*.conf\n"+
			"Host *.example.com\n  KexAlgorithms mlkem768x25519-sha256\n")
	write(t, filepath.Join(root, "etc/ssh/ssh_config.d/50-policy.conf"),
		"Match final all\n  Include /etc/policy/openssh.config\n")
	write(t, filepath.Join(root, "etc/policy/openssh.config"),
		"Ciphers aes256-ctr\nKexAlgorithms ecdh-sha2-nistp256\nKexAlgorithms mlkem768x25519-sha256\n")

	config := sysconfig.ReadSSHClientConfig(root, "/etc/ssh/ssh_config")
	if config.KexAlgorithms != "ecdh-sha2-nistp256" || config.KexFile != "/etc/policy/openssh.config" {
		t.Errorf("every connection: %+v", config)
	}
	// Ciphers for every connection come from the crypto policy's file.
	if config.Ciphers != "aes256-ctr" || config.CiphersFile != "/etc/policy/openssh.config" {
		t.Errorf("Ciphers: %q in %q", config.Ciphers, config.CiphersFile)
	}
	if len(config.HostSettings) != 1 || config.HostSettings[0].Condition != "Host *.example.com" {
		t.Errorf("for some hosts: %+v", config.HostSettings)
	}
	if sysconfig.ReadSSHClientConfig(root, "/usr/local/etc/ssh/ssh_config") != nil {
		t.Error("a missing file should give nil")
	}

	// Settings before any block, and in "Host *", count too; first wins.
	write(t, filepath.Join(root, "etc/ssh/other_config"),
		"Host *\n  KexAlgorithms curve25519-sha256\nHost *\n  KexAlgorithms mlkem768x25519-sha256\n")
	if config := sysconfig.ReadSSHClientConfig(root, "/etc/ssh/other_config"); config.KexAlgorithms != "curve25519-sha256" {
		t.Errorf("Host *: %+v", config)
	}
}

func TestSSHClientParts(t *testing.T) {
	report := &hostreport.Report{SSHClients: []opensshreport.Client{{
		Path: "/etc/ssh/ssh_config", Program: "/usr/bin/ssh", Version: "10.0",
		Overrides: []opensshreport.ClientOverride{{Condition: "Host old", Value: "curve25519-sha256"}},
	}}}
	parts := clientParts(report)
	if len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyYes {
		t.Fatalf("default list on 10.0: %+v", parts)
	}
	if want := "1 other setting applies only to some hosts"; !strings.Contains(parts[0].Why, want) {
		t.Errorf("why %q lacks %q", parts[0].Why, want)
	}

	report.SSHClients[0].KexSetting = "curve25519-sha256"
	if parts := clientParts(report); parts[0].PostQuantum != hostreport.ReadyNo {
		t.Errorf("a list with no post-quantum entry: %+v", parts)
	}
	report.SSHClients[0].Unreadable = "/etc/ssh/ssh_config"
	if parts := clientParts(report); len(parts) != 0 {
		t.Errorf("an unreadable file gives no answer: %+v", parts)
	}
}

// TestJudgedByConfig: the version-only answer for an ssh.exe whose
// configuration was read is left out, whatever the capitals or view.
func TestJudgedByConfig(t *testing.T) {
	report := &hostreport.Report{SSHClients: []opensshreport.Client{{Program: `C:\Windows\System32\OpenSSH\ssh.exe`}}}
	for path, want := range map[string]bool{
		`C:\Windows\System32\OpenSSH\ssh.exe`:  true,
		`c:\windows\system32\openssh\SSH.EXE`:  true,
		`C:\Windows\Sysnative\OpenSSH\ssh.exe`: true,
		`C:\Program Files\Git\usr\bin\ssh.exe`: false,
	} {
		if got := JudgedByConfig(report, path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

// TestWindowsSSHClientParts: Microsoft's build is post-quantum only from 10.0.
func TestWindowsSSHClientParts(t *testing.T) {
	report := &hostreport.Report{SSHClients: []opensshreport.Client{{Path: "ssh_config", Program: "ssh.exe", Version: "9.5", WindowsBuild: true}}}
	if parts := clientParts(report); len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyNo {
		t.Errorf("9.5: %+v", parts)
	}
	// No setting gives 9.5 a post-quantum key exchange, whatever is set now.
	for _, setting := range []string{"", "curve25519-sha256"} {
		report.SSHClients[0].KexSetting = setting
		if part := clientParts(report)[0]; part.PostQuantum != hostreport.ReadyNo {
			t.Errorf("9.5 with KexAlgorithms %q: %+v", setting, part)
		}
	}
	report.SSHClients[0].Version, report.SSHClients[0].KexSetting = "10.0", ""
	if parts := clientParts(report); parts[0].PostQuantum != hostreport.ReadyYes {
		t.Errorf("10.0: %+v", parts)
	}
}

// TestMatchConditions: a block whose every condition is true for every
// connection is the machine's answer; one that needs a host, a user or a
// command is not (a command is never run). An Include of a user's own file
// is not followed, but is listed.
func TestMatchConditions(t *testing.T) {
	tests := []struct {
		block    string
		everyone bool
	}{
		{"Host *", true},
		{"Host * !secret", false},
		{"Host foo *", true},
		{"Host *.example.com", false},
		{"Match all", true},
		{"Match final all", true},
		{"Match host *", true},
		{"Match originalhost * user *", true},
		{"Match canonical host *", false},
		{"Match host *.example.com", false},
		{"Match user backup", false},
		{"Match host * exec \"test -f /x\"", false},
		{"Match exec \"true\"", false},
		{"Match localnetwork 10.0.0.0/8", false},
		{"Match host", false},
	}
	for _, test := range tests {
		root := t.TempDir()
		write(t, filepath.Join(root, "etc/ssh/ssh_config"), test.block+"\n  KexAlgorithms mlkem768x25519-sha256\n")
		config := sysconfig.ReadSSHClientConfig(root, "/etc/ssh/ssh_config")
		if got := config.KexAlgorithms != ""; got != test.everyone {
			t.Errorf("%q: for every connection = %v, want %v", test.block, got, test.everyone)
		}
	}

	root := t.TempDir()
	write(t, filepath.Join(root, "etc/ssh/ssh_config"), "Include ~/.ssh/config.d/*.conf /etc/ssh/ssh_config.d/*.conf\n")
	write(t, filepath.Join(root, "etc/ssh/ssh_config.d/a.conf"), "KexAlgorithms curve25519-sha256\n")
	config := sysconfig.ReadSSHClientConfig(root, "/etc/ssh/ssh_config")
	if config.KexAlgorithms != "curve25519-sha256" || len(config.UserIncludes) != 1 || config.UserIncludes[0] != "~/.ssh/config.d/*.conf" {
		t.Errorf("user include: %+v", config)
	}
}

// write creates a file, and the folders above it, for a test.
func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
