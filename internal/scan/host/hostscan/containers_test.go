package hostscan

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// TestFindPathsAsksTheSubjects checks that the files of the subjects
// (subject.Pathed) are among those looked up in the container folders, so
// that a setting inside a container is reported as the container's.
func TestFindPathsAsksTheSubjects(t *testing.T) {
	report := &hostreport.Report{
		SSHServers:     []hostreport.SSHServer{{Path: "/etc/ssh/sshd_config"}},
		SSHClients:     []hostreport.SSHClient{{Path: "/etc/ssh/ssh_config"}},
		DiskEncryption: &hostreport.DiskEncryption{Volumes: []hostreport.EncryptedVolume{{Device: "/dev/sda3"}}},
		VPN: &hostreport.VPNSettings{
			IPsec:     []hostreport.IPsecConnection{{File: "/etc/swanctl/swanctl.conf"}},
			WireGuard: []hostreport.WireGuardTunnel{{File: "/etc/wireguard/wg0.conf"}},
		},
		Certificates: []hostreport.MachineCertificate{{Store: "/etc/nginx/server.pem"}},
	}
	paths := findPaths(report)
	for _, want := range []string{"/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/dev/sda3",
		"/etc/swanctl/swanctl.conf", "/etc/wireguard/wg0.conf", "/etc/nginx/server.pem"} {
		if !slices.Contains(paths, want) {
			t.Errorf("%s is not looked up: %q", want, paths)
		}
	}
}
