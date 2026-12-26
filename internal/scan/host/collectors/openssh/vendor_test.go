package openssh

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// SUSE's OpenSSH reads /usr/etc/ssh if /etc/ssh has no file of that name (tried with "sshd -T"
// on openSUSE Leap 16.0, 2026-12-26). The host keys stay in /etc/ssh.
func TestSettingsOfTheDistribution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the places looked in are those of Linux")
	}
	const (
		vendorServer, vendorClient = "/usr/etc/ssh/sshd_config", "/usr/etc/ssh/ssh_config"
		knows                      = "x\x00OpenSSH_10.0p2\x00" + vendorServer + "\x00" + vendorClient + "\x00"
		plain                      = "x\x00OpenSSH_10.0p2\x00"
	)
	for name, test := range map[string]struct {
		program string
		own     bool   // /etc/ssh has the files too
		path    string // the folder of the settings read, "" if no server is found
	}{
		"the distribution's":           {knows, false, "/usr/etc/ssh"},
		"the administrator's":          {knows, true, "/etc/ssh"},
		"a program without that place": {plain, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{"/usr/sbin/sshd": test.program, "/usr/bin/ssh": test.program,
				vendorServer: "Ciphers aes128-ctr\n", vendorClient: "Ciphers aes128-ctr\n", "/etc/ssh/ssh_host_ed25519_key.pub": ed25519Key}
			if test.own {
				files["/etc/ssh/sshd_config"], files["/etc/ssh/ssh_config"] = "Ciphers aes256-ctr\n", "Ciphers aes256-ctr\n"
			}
			for name, text := range files {
				write(t, filepath.Join(root, name), text)
			}
			report := &hostreport.Report{}
			Server{}.Collect(report, root, nil)
			collectClients(report, root)

			if len(report.SSHClients) != 1 {
				t.Fatalf("clients: %+v", report.SSHClients)
			}
			client := report.SSHClients[0]
			if test.path == "" {
				if len(report.SSHServers) != 0 || len(client.Files) != 0 {
					t.Errorf("servers %+v, client's files %q", report.SSHServers, client.Files)
				}
				return
			}
			if len(report.SSHServers) != 1 {
				t.Fatalf("servers: %+v", report.SSHServers)
			}
			server := report.SSHServers[0]
			if server.Path != test.path+"/sshd_config" || server.Version != "10.0" || server.CiphersSetIn != server.Path || len(server.HostKeys) != 1 {
				t.Errorf("server: %+v", server)
			}
			if client.Path != test.path+"/ssh_config" || client.CiphersSetIn != client.Path {
				t.Errorf("client: %+v", client)
			}
		})
	}
}
